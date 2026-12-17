use std::{ffi::OsString, path::Path};

use meta_mesh_workspace::AppAuthority;

use crate::{Effect, GatewayError, KeeperProvisioning};

/// Run a Keeper with the application's authority and standard CLI arguments.
pub async fn run<A: AppAuthority>(
    authority: impl Fn() -> A + Send + Sync + 'static,
    args: &[OsString],
) -> Result<(), GatewayError>
where
    A::Error: std::fmt::Display,
    A::State: serde::Serialize,
{
    match args {
        [command, invite, directory] if command == "join" => {
            let relay = std::env::var("MESH_KEEPER_RELAY_URL").ok();
            KeeperProvisioning::pair_invitation(
                invite.to_str().ok_or("Invalid Keeper invitation")?,
                Path::new(directory),
                relay.as_deref(),
            )
            .await?;
            println!("Keeper joined");
            Ok(())
        }
        [command, directory] if command == "run" || command == "inspect" => {
            open(authority, Path::new(directory), command == "inspect").await
        }
        _ => Err(
            "Usage: mesh-keeper join INVITATION DIRECTORY | run DIRECTORY | inspect DIRECTORY"
                .into(),
        ),
    }
}

async fn open<A: AppAuthority>(
    authority: impl Fn() -> A + Send + Sync + 'static,
    directory: &Path,
    inspect: bool,
) -> Result<(), GatewayError>
where
    A::Error: std::fmt::Display,
    A::State: serde::Serialize,
{
    let keeper = KeeperProvisioning::load(&directory.join("provisioning.json"))?
        .open(authority, directory)
        .await?;
    if inspect {
        let state = keeper.replica().read_projection().await;
        keeper.close().await?;
        println!("{}", serde_json::to_string(&state?)?);
        return Ok(());
    }

    println!("Keeper listening");
    let outcome = tokio::select! {
        result = keeper.run(|effect| async move {
            if matches!(effect, Effect::Invalidate { .. }) {
                println!("Workspace updated");
            }
            Ok(None)
        }, |message| eprintln!("{message}")) => result,
        result = tokio::signal::ctrl_c() => result.map_err(GatewayError::from),
    };
    let shutdown = keeper.close().await;
    outcome.and(shutdown)
}
