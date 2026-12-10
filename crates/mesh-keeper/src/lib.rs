//! An always-on replica with an optional application-owned HTTP/SSR adapter.

use std::{future::Future, sync::Arc};

use automerge::transaction::CommitOptions;
use meta_mesh_native::workspace::NativeWorkspaceRunner;
use meta_mesh_workspace::{AppAuthority, Effect, Event, Participant};

pub use meta_mesh_workspace::KeeperPolicy;

pub type GatewayError = Box<dyn std::error::Error + Send + Sync>;
pub use meta_mesh_native::workspace::GatewayBlobStream;
pub use meta_mesh_native::workspace::WorkspaceBlobDescriptor;

/// An application mounts these methods behind its own HTTP authentication and
/// authorization. Every operation uses the same durable replica as the Iroh peer.
#[allow(async_fn_in_trait)]
pub trait GatewayAdapter {
    type Command;
    type Projection;

    async fn read_projection(&self) -> Result<Self::Projection, GatewayError>;
    async fn submit_scoped_command(
        &self,
        command: &Self::Command,
    ) -> Result<Self::Projection, GatewayError>;
    async fn read_blob_range(
        &self,
        descriptor: WorkspaceBlobDescriptor,
        offset: u64,
        length: u64,
    ) -> Result<GatewayBlobStream<'_>, GatewayError>;
}

/// A Keeper holds replica credentials. Authoring is available only through a
/// separately configured scoped Gateway, and all writes still enter AppAuthority.
pub struct Keeper<A> {
    runner: Arc<NativeWorkspaceRunner<A>>,
}

impl<A: AppAuthority> Keeper<A>
where
    A::Error: std::fmt::Display,
{
    pub fn new(runner: NativeWorkspaceRunner<A>) -> Self {
        Self {
            runner: Arc::new(runner),
        }
    }

    pub fn replica(&self) -> &NativeWorkspaceRunner<A> {
        &self.runner
    }

    /// Flushes the workspace replica after all Gateway handles have been released.
    pub async fn close(self) -> Result<(), GatewayError> {
        Arc::try_unwrap(self.runner)
            .map_err(|_| "Keeper still has active Gateway handles")?
            .close()
            .await
    }

    pub fn gateway(&self, participant: Option<Participant>) -> Result<Gateway<A>, GatewayError> {
        if participant.as_ref().is_some_and(|participant| {
            !matches!(participant.grant.as_ref(), Some(grant)
                if grant.payload.role == meta_mesh_core::WorkspaceRole::Automation && grant.payload.automation.is_some())
        }) {
            return Err("Keeper gateway requires a separate scoped participant grant".into());
        }
        Ok(Gateway {
            keeper: self.runner.clone(),
            participant,
        })
    }

    pub async fn run<H, F>(&self, hooks: H, report_error: impl Fn(&str)) -> Result<(), GatewayError>
    where
        H: Fn(Effect) -> F,
        F: Future<Output = Result<Option<Event>, GatewayError>>,
    {
        self.runner.run(hooks, report_error).await
    }
}

pub struct Gateway<A> {
    keeper: Arc<NativeWorkspaceRunner<A>>,
    participant: Option<Participant>,
}

impl<A: AppAuthority> GatewayAdapter for Gateway<A>
where
    A::Error: std::fmt::Display,
{
    type Command = A::Command;
    type Projection = A::State;

    async fn read_projection(&self) -> Result<Self::Projection, GatewayError> {
        self.keeper.read_projection().await
    }

    async fn submit_scoped_command(
        &self,
        command: &A::Command,
    ) -> Result<Self::Projection, GatewayError> {
        let participant = self
            .participant
            .as_ref()
            .ok_or("Keeper gateway has no authoring credential")?;
        self.keeper
            .submit(command, participant, CommitOptions::default())
            .await?;
        self.read_projection().await
    }

    async fn read_blob_range(
        &self,
        descriptor: WorkspaceBlobDescriptor,
        offset: u64,
        length: u64,
    ) -> Result<GatewayBlobStream<'_>, GatewayError> {
        Ok(Box::pin(
            self.keeper
                .read_blob_range(descriptor, offset, length)
                .await?,
        ))
    }
}
