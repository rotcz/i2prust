use super::*;

#[derive(Debug, Default)]
struct FakeSession {
    name: String,
    queue: VecDeque<Vec<u8>>,
}

impl SendQueueOwner for FakeSession {
    fn drain_send_queue(&mut self) -> VecDeque<Vec<u8>> {
        std::mem::take(&mut self.queue)
    }
    fn accept_send_queue(&mut self, queue: VecDeque<Vec<u8>>) {
        self.queue = queue;
    }
}

fn session(name: &str) -> FakeSession {
    FakeSession {
        name: name.into(),
        queue: VecDeque::new(),
    }
}

#[test]
fn conn_id_unmask_matches_sender() {
    // The golden Data datagram is reused here: the sender masked its connID
    // with the mask taken from enc[pt-8..pt+4], while the server draws its
    // unmasking window from len-24.
    let keys: [u8; 64] = std::array::from_fn(|i| i as u8);
    let intro = [0x55u8; 32];
    let plain = b"0123456789abcdef";
    let d = crate::data_phase::send_data(0x0102030405060708, 1, 0, &keys, &intro, plain);
    assert_eq!(unmask_conn_id(&intro, &d), Some(0x0102030405060708));
    // A different intro key yields a connID that is merely noise.
    assert_ne!(unmask_conn_id(&[0x66u8; 32], &d), Some(0x0102030405060708));
    assert_eq!(unmask_conn_id(&intro, &d[..20]), None);
}

#[test]
fn lookup_and_remove() {
    let mut reg = SessionRegistry::new();
    reg.insert_with_hash(1, [0xAA; 32], session("a"));
    reg.insert_with_hash(2, [0xBB; 32], session("b"));
    assert_eq!(reg.by_conn(1).unwrap().name, "a");
    assert_eq!(reg.by_hash(&[0xBB; 32]).unwrap().name, "b");
    assert!(reg.by_conn(3).is_none());
    reg.remove_by_conn(1);
    assert!(reg.by_conn(1).is_none());
    assert!(reg.by_hash(&[0xAA; 32]).is_none());
    assert_eq!(reg.len(), 1);
}

#[test]
fn add_by_router_hash_replaces_and_moves_queue() {
    let mut reg = SessionRegistry::new();
    let mut old = session("old");
    old.queue.push_back(b"queued-frame".to_vec());
    reg.insert_with_hash(1, [0xEE; 32], old);

    let new = session("new");
    let id = reg.add_by_router_hash(2, [0xEE; 32], new);

    assert_eq!(reg.len(), 1);
    assert!(reg.by_conn(1).is_none(), "old connID deregistered");
    let entry = reg.by_conn(2).unwrap();
    assert_eq!(entry.name, "new");
    assert_eq!(entry.queue.front().unwrap(), b"queued-frame");
    assert_eq!(reg.by_hash(&[0xEE; 32]).unwrap().name, "new");
    let _ = id;
}
