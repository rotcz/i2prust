use super::*;

#[tokio::test]
async fn cancelling_wakes_every_waiter_once() {
    let handle = SendCancel::new();
    assert!(!handle.is_cancelled());
    let waiters: Vec<_> = (0..3)
        .map(|_| {
            let handle = handle.clone();
            tokio::spawn(async move { handle.cancelled().await })
        })
        .collect();
    // A waiter that begins after the cancellation has already been signalled
    // returns at once, without waiting for a change that will never come.
    handle.cancel();
    assert!(handle.is_cancelled());
    for waiter in waiters {
        tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
            .await
            .expect("the waiter wakes")
            .expect("the waiter joins");
    }
    tokio::time::timeout(std::time::Duration::from_millis(50), handle.cancelled())
        .await
        .expect("a late waiter returns at once");
}
