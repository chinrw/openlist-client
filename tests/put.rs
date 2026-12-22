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

#[tokio::test]
async fn put_does_not_retry_when_reply_is_lost() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = Arc::clone(&hits);
    let server = tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                match socket.read_u8().await {
                    Ok(byte) => request.push(byte),
                    Err(_) => break,
                }
            }
            let head = String::from_utf8_lossy(&request);
            let content_length = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("content-length")
                        .then(|| value.trim().parse::<usize>().ok())
                        .flatten()
                })
                .unwrap_or(0);
            let mut body = vec![0; content_length];
            let _ = socket.read_exact(&mut body).await;
            seen.fetch_add(1, Ordering::SeqCst);
            // Drop without sending any HTTP response.
            drop(socket);
        }
    });

    let config = openlist_client::Config::with_token(
        format!("http://{addr}").parse().unwrap(),
        "settings-token",
    );
    let client = openlist_client::Client::new(config).unwrap();
    let error = client
        .put_bytes("/dir/lost.bin", vec![0, 255, 128].into())
        .await
        .unwrap_err();
    assert!(matches!(error, Error::Transport { .. }), "{error:?}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    server.abort();
}
