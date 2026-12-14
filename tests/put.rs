mod common;

use common::{Fault, start};
use openlist_client::Error;

#[tokio::test]
async fn put_preserves_binary_data_and_path_and_invalidates_parent() {
    let server = start().await;
    server.fake.put("/dir", vec![]);
    let client = server.client();
    let path = "/dir/海报 1+%23.jpg";
    client.list("/dir").await.unwrap();
    client
        .put_bytes(path, vec![0, 255, 128].into())
        .await
        .unwrap();
    assert_eq!(server.fake.hits("put", path), 1);
    client.list("/dir").await.unwrap();
    assert_eq!(server.fake.hits("list", "/dir"), 2);
}

#[tokio::test]
async fn put_does_not_retry_or_send_invalid_paths() {
    let server = start().await;
    let client = server.client();
    for path in ["/", "/a/../b"] {
        assert!(matches!(
            client.put_bytes(path, bytes::Bytes::new()).await,
            Err(Error::InvalidPath { .. })
        ));
    }
    server.fake.fault("put", "/file", Fault::Status(502, None));
    assert!(matches!(
        client.put_bytes("/file", vec![0, 255, 128].into()).await,
        Err(Error::Http { status: 502, .. })
    ));
    assert_eq!(server.fake.hits("put", "/file"), 1);
}
