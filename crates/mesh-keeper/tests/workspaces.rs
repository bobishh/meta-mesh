use std::{
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use automerge::transaction::CommitOptions;
use futures_lite::{StreamExt, pin};
use iroh::RelayMode;
use mesh_keeper::{GatewayAdapter, Keeper, WorkspaceBlobDescriptor};
use meta_mesh_native::{NativeNode, NativeNodeOptions, workspace::NativeWorkspaceRunner};
use meta_mesh_workspace::{Event, test_support::*};

#[path = "support/counter.rs"]
mod counter;
use counter::CounterAuthority;
use meta_mesh_workspace::AppAuthority;

/// Both products run the same Keeper, over real Iroh RPC. The author is offline
/// while the Keeper restarts, then the scoped gateway writes to that replica.
#[tokio::test]
async fn two_authorities_share_keeper_restart_and_gateway_convergence() {
    prove(
        || TextAuthority::<0>,
        "offline author".into(),
        "gateway edit".into(),
        Some("offline author".to_owned()),
        Some("gateway edit".to_owned()),
    )
    .await;
    prove(|| CounterAuthority, 13, 9, 13, 22).await;
}

async fn prove<A>(
    authority: fn() -> A,
    initial_command: A::Command,
    gateway_command: A::Command,
    first_projection: A::State,
    final_projection: A::State,
) where
    A: AppAuthority + 'static,
    A::Error: std::fmt::Display,
    A::State: PartialEq + std::fmt::Debug,
{
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let handshake = |participant: &_, device: &str, endpoint: &str, tab: &str| {
        handshake_at(participant, device, endpoint, tab, now)
    };
    let directory = tempfile::tempdir().unwrap();
    let (writer, writer_device) = identity(1, 2);
    let (keeper_identity, keeper_device) = member(&writer, 3, 4, "visitor");
    let (gateway_identity, _) = member(&writer, 5, 6, "automation");
    let (reader_identity, reader_device) = member(&writer, 7, 8, "visitor");
    let snapshot = snapshot(&writer);
    let node = |value| NativeNodeOptions {
        secret: Some([value; 32]),
        relay_mode: RelayMode::Disabled,
        storage_path: Some(directory.path().join(format!("blobs-{value}"))),
        ..Default::default()
    };
    let writer_node = Arc::new(NativeNode::start_workspace(node(9)).await.unwrap());
    let keeper_node = Arc::new(NativeNode::start_workspace(node(10)).await.unwrap());
    let reader_node = Arc::new(NativeNode::start_workspace(node(11)).await.unwrap());
    let maker = |identity: &meta_mesh_workspace::Participant,
                 device: &str,
                 node: Arc<NativeNode>,
                 file: &str| {
        let local_handshake =
            handshake(identity, device, &node.endpoint_id().to_string(), "native");
        NativeWorkspaceRunner::open(
            authority,
            snapshot.clone(),
            workspace_config(identity, device, false),
            local_handshake,
            node,
            None,
            &directory.path().join(file),
            [94; 32],
        )
        .unwrap()
    };
    let author = maker(&writer, &writer_device, writer_node.clone(), "writer");
    let keeper = Keeper::new(maker(
        &keeper_identity,
        &keeper_device,
        keeper_node.clone(),
        "keeper",
    ));
    let writer_hello = handshake(
        &writer,
        &writer_device,
        &writer_node.endpoint_id().to_string(),
        "native",
    );
    let keeper_hello = handshake(
        &keeper_identity,
        &keeper_device,
        &keeper_node.endpoint_id().to_string(),
        "native",
    );
    keeper
        .replica()
        .register_peer(writer_node.addr(), writer_hello)
        .await
        .unwrap();
    author
        .register_peer(keeper_node.addr(), keeper_hello.clone())
        .await
        .unwrap();
    author
        .submit(&initial_command, &writer, CommitOptions::default())
        .await
        .unwrap();

    let delivery = author.dispatch(Event::Tick).await.unwrap();
    let inbox = keeper_node.rpc_inbox();
    let ((), ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(
            author.drive(delivery, &|_| async { Ok(None) }, &|error| panic!(
                "{error}"
            )),
            async {
                keeper
                    .replica()
                    .handle_rpc(inbox.receive().await.unwrap())
                    .await
                    .unwrap();
            }
        )
    })
    .await
    .unwrap();
    let chunk = meta_mesh_core::blob::BLOB_CHUNK_BYTES;
    let blob: Vec<_> = (0..3 * chunk + 21)
        .map(|offset| ((offset ^ (offset >> 13)) % 251) as u8)
        .collect();
    let descriptor = WorkspaceBlobDescriptor::from_bytes(
        &blob,
        "test".into(),
        "application/octet-stream".into(),
    )
    .unwrap();
    author
        .store_blob(descriptor.clone(), blob.as_slice())
        .await
        .unwrap();
    let writer_inbox = writer_node.rpc_inbox();
    let (cached, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(keeper.replica().cache_blob(descriptor.clone()), async {
            for _ in 0..meta_mesh_core::blob::chunk_count(descriptor.size) {
                author
                    .handle_rpc(writer_inbox.receive().await.unwrap())
                    .await
                    .unwrap();
            }
        })
    })
    .await
    .unwrap();
    cached.unwrap();
    drop(author);
    Arc::try_unwrap(writer_node)
        .ok()
        .unwrap()
        .close()
        .await
        .unwrap();
    let offset = 2 * chunk + 8;
    drop(keeper);
    Arc::try_unwrap(keeper_node)
        .ok()
        .unwrap()
        .close()
        .await
        .unwrap();
    let keeper_node = Arc::new(NativeNode::start_workspace(node(10)).await.unwrap());
    // Bind to the same encrypted checkpoint and native Iroh blob directory.
    let keeper = Keeper::new(maker(
        &keeper_identity,
        &keeper_device,
        keeper_node.clone(),
        "keeper",
    ));
    let readonly = keeper.gateway(None).unwrap();
    assert_eq!(readonly.read_projection().await.unwrap(), first_projection);
    assert!(
        readonly
            .submit_scoped_command(&gateway_command)
            .await
            .is_err()
    );
    assert!(keeper.gateway(Some(writer)).is_err());
    {
        let range = readonly
            .read_blob_range(descriptor.clone(), offset as u64, 7)
            .await
            .unwrap();
        pin!(range);
        assert_eq!(
            &range.try_next().await.unwrap().unwrap()[..],
            &blob[offset..offset + 7]
        );
    }
    let gateway = keeper.gateway(Some(gateway_identity)).unwrap();
    assert_eq!(
        gateway
            .submit_scoped_command(&gateway_command)
            .await
            .unwrap(),
        final_projection
    );

    let reader = maker(
        &reader_identity,
        &reader_device,
        reader_node.clone(),
        "reader",
    );
    reader
        .register_peer(keeper_node.addr(), keeper_hello)
        .await
        .unwrap();
    keeper
        .replica()
        .register_peer(
            reader_node.addr(),
            handshake(
                &reader_identity,
                &reader_device,
                &reader_node.endpoint_id().to_string(),
                "native",
            ),
        )
        .await
        .unwrap();
    // Multiple journal entries can arrive in either order; causal admission resolves their dependencies.
    for _ in 0..2 {
        let effects = keeper.replica().dispatch(Event::Tick).await.unwrap().into_iter()
            .filter(|effect| matches!(effect, meta_mesh_workspace::Effect::SendPeer { device, .. } if device == &reader_device)).collect();
        let receiver = reader_node.rpc_inbox();
        tokio::time::timeout(Duration::from_secs(20), async {
            tokio::join!(
                keeper
                    .replica()
                    .drive(effects, &|_| async { Ok(None) }, &|error| panic!("{error}")),
                async {
                    reader
                        .handle_rpc(receiver.receive().await.unwrap())
                        .await
                        .unwrap();
                }
            );
        })
        .await
        .unwrap();
    }
    let range = reader
        .read_blob_range(descriptor, offset as u64, 7)
        .await
        .unwrap();
    pin!(range);
    let receiver = keeper_node.rpc_inbox();
    let (received, ()) = tokio::time::timeout(Duration::from_secs(20), async {
        tokio::join!(range.try_next(), async {
            keeper
                .replica()
                .handle_rpc(receiver.receive().await.unwrap())
                .await
                .unwrap();
        })
    })
    .await
    .unwrap();
    assert_eq!(&received.unwrap().unwrap()[..], &blob[offset..offset + 7]);
    assert_eq!(reader.read_projection().await.unwrap(), final_projection);
}
