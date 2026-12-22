mod common;

use std::time::{Duration, Instant};

use common::{Fault, file, start};
use openlist_client::{Client, Error};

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
    assert_eq!(
        server.fake.put_bodies.lock().unwrap().as_slice(),
        [(path.to_owned(), vec![0, 255, 128])]
    );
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

#[tokio::test]
async fn put_over_budget_pause_is_rate_limited() {
    for status in [429u16, 503] {
        let server = start().await;
        server
            .fake
            .fault("put", "/dir/a.bin", Fault::Status(status, Some("301")));
        let client = server.client();
        let err = client
            .put_bytes("/dir/a.bin", vec![1].into())
            .await
            .unwrap_err();
        assert!(matches!(err, Error::RateLimited), "{status}: {err:?}");
        assert_eq!(server.fake.hits("put", "/dir/a.bin"), 1);
    }
}

#[tokio::test]
async fn put_expired_token_relogins_once_or_fails_with_login_error() {
    let server = start().await;
    server.fake.put("/dir", vec![]);
    let client = server.client();
    client.list("/dir").await.unwrap();
    assert_eq!(server.fake.logins(), 1);

    // Auth::Password re-logins once and completes the PUT.
    server.fake.expire_tokens();
    client
        .put_bytes("/dir/a.bin", vec![1, 2].into())
        .await
        .unwrap();
    assert_eq!(server.fake.logins(), 2);
    assert_eq!(server.fake.hits("put", "/dir/a.bin"), 2);

    // Persistent 401 stops after one re-login.
    server
        .fake
        .fault("put", "/dir/b.bin", Fault::Code(401, "invalidated"));
    server
        .fake
        .fault("put", "/dir/b.bin", Fault::Code(401, "invalidated"));
    let err = client
        .put_bytes("/dir/b.bin", vec![1].into())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api { code: 401, .. }), "{err:?}");
    assert_eq!(server.fake.logins(), 3);
    assert_eq!(server.fake.hits("put", "/dir/b.bin"), 2);

    // Auth::Token returns Error::Login without logging in.
    let token_client = Client::new(server.token_config("revoked-token")).unwrap();
    let err = token_client
        .put_bytes("/dir/c.bin", vec![1].into())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Login { code: 401, .. }), "{err:?}");
    assert_eq!(server.fake.logins(), 3);
    assert_eq!(server.fake.hits("put", "/dir/c.bin"), 1);

    // Auth::Anonymous returns Error::Login without logging in when guest is off.
    let guest_client = Client::new(server.guest_config()).unwrap();
    let err = guest_client
        .put_bytes("/dir/d.bin", vec![1].into())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Login { code: 401, .. }), "{err:?}");
    assert_eq!(server.fake.logins(), 3);
    assert_eq!(server.fake.hits("put", "/dir/d.bin"), 1);
}

#[tokio::test]
async fn put_shares_mutate_budget_throttles_only_on_markers_and_invalidates_precisely() {
    let server = start().await;
    server.fake.put("/dir", vec![file("a", 1), file("a2", 2)]);
    let mut config = server.config();
    config.mutate_rate = 10.0;
    config.link_rate = 1000.0;
    let client = Client::new(config).unwrap();

    client.list("/dir").await.unwrap();
    client.link("/dir/a").await.unwrap();
    client.link("/dir/a2").await.unwrap();

    // Empty payload succeeds and invalidates /dir and /dir/a but not sibling /dir/a2.
    let started = Instant::now();
    client
        .put_bytes("/dir/a", bytes::Bytes::new())
        .await
        .unwrap();
    assert_eq!(
        server.fake.put_bodies.lock().unwrap().as_slice(),
        [("/dir/a".to_owned(), Vec::new())]
    );
    client.list("/dir").await.unwrap();
    client.link("/dir/a").await.unwrap();
    client.link("/dir/a2").await.unwrap();
    assert_eq!(server.fake.hits("list", "/dir"), 2);
    assert_eq!(server.fake.hits("link", "/dir/a"), 2);
    assert_eq!(
        server.fake.hits("link", "/dir/a2"),
        1,
        "sibling link must stay cached"
    );

    // remove() shares the mutate_rate pacer with put_bytes().
    client.remove("/dir", &["a".to_owned()]).await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(90),
        "elapsed {:?} should respect shared mutate_rate",
        started.elapsed()
    );

    // Non-null JSON data is accepted.
    server.fake.fault(
        "put",
        "/dir/non-null",
        Fault::Json(serde_json::json!({
            "code": 200,
            "message": "success",
            "data": {"task": {"id": "t1"}}
        })),
    );
    client
        .put_bytes("/dir/non-null", vec![7].into())
        .await
        .unwrap();

    // Bare HTTP 502 does not halve mutate_rate.
    server
        .fake
        .fault("put", "/dir/bare502", Fault::Status(502, None));
    let err = client
        .put_bytes("/dir/bare502", vec![1].into())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Http { status: 502, .. }), "{err:?}");
    assert_eq!(client.limits().mutate_rate, 10.0);

    // Explicit 115 throttle marker halves mutate_rate without touching link_rate.
    server.fake.fault(
        "put",
        "/dir/throttled",
        Fault::Code(500, "770004 已达到当前访问上限"),
    );
    let err = client
        .put_bytes("/dir/throttled", vec![1].into())
        .await
        .unwrap_err();
    assert!(matches!(err, Error::Api { code: 500, .. }), "{err:?}");
    assert_eq!(client.limits().mutate_rate, 5.0);
    assert_eq!(client.limits().link_rate, 1000.0);
}

#[tokio::test]
async fn cancelled_put_still_invalidates_cache() {
    let server = start().await;
    server.fake.put("/dir", vec![file("a", 1)]);
    let client = server.client();
    client.list("/dir").await.unwrap();
    client.link("/dir/a").await.unwrap();
    *server.fake.put_delay.lock().unwrap() = Duration::from_millis(300);

    let upload = {
        let client = client.clone();
        tokio::spawn(async move { client.put_bytes("/dir/a", vec![1].into()).await })
    };
    tokio::time::sleep(Duration::from_millis(80)).await;
    upload.abort();
    let _ = upload.await;

    client.list("/dir").await.unwrap();
    client.link("/dir/a").await.unwrap();
    assert_eq!(server.fake.hits("list", "/dir"), 2);
    assert_eq!(server.fake.hits("link", "/dir/a"), 2);
}
