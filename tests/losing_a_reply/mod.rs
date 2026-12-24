//! A proxy between the application and PostgreSQL that passes everything through until the test arms it. Armed, it lets
//! the next statement the test names reach the database, waits for the database to finish it, and cuts the connection
//! instead of passing the reply on. PostgreSQL only: the proxy reads its wire protocol.

use std::io::{Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;

/// What the test and the threads of the proxy share: the start of the statement to cut after, while armed, and how
/// many connections were cut.
#[derive(Default)]
struct Cut {
    after: Mutex<Option<&'static str>>,
    done: AtomicUsize,
}

impl Cut {
    /// Whether `sent` holds the statement to cut after; asked once more, it holds it no longer.
    fn is_due(&self, sent: &[u8]) -> bool {
        self.after
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take_if(|statement| sent.windows(statement.len()).any(|part| part == statement.as_bytes()))
            .is_some()
    }
}

/// The address the test's application connects to, and what arms the cut.
pub struct Proxy {
    pub url: String,
    cut: Arc<Cut>,
}

impl Proxy {
    /// Listens on a port of its own and forwards each connection to the database of `url`.
    pub fn in_front_of(url: &str) -> Self {
        let (scheme, rest) = url.split_once("://").expect("a database URL");
        let (credentials, rest) = rest.rsplit_once('@').expect("a URL with credentials");
        let (server, path) = rest.split_once('/').expect("a URL with a database");
        let listener = TcpListener::bind("127.0.0.1:0").expect("a free port");
        let port = listener.local_addr().expect("the proxy's address").port();
        let cut = Arc::new(Cut::default());

        let server = server.to_owned();
        let shared = Arc::clone(&cut);
        thread::spawn(move || {
            for client in listener.incoming().flatten() {
                let database = TcpStream::connect(&server).expect("the database");
                relay(client, database, Arc::clone(&shared));
            }
        });

        Self {
            url: format!("{scheme}://{credentials}@127.0.0.1:{port}/{path}"),
            cut,
        }
    }

    /// Cuts the connection that next prepares a statement with `sql` in it, once the database has run it.
    pub fn cut_after(&self, sql: &'static str) {
        *self.cut.after.lock().unwrap_or_else(PoisonError::into_inner) = Some(sql);
    }

    /// How many connections were cut.
    pub fn cuts(&self) -> usize {
        self.cut.done.load(Ordering::SeqCst)
    }
}

/// Passes bytes both ways. The client's side notices the statement while armed. From then on the database's side passes on
/// its reply message by message, also those preparing the statement, until the database says the statement is done
/// (`CommandComplete`); at the end of that reply (`ReadyForQuery`) it closes both sockets instead.
fn relay(client: TcpStream, database: TcpStream, cut: Arc<Cut>) {
    let cutting = Arc::new(AtomicBool::new(false));

    let (mut from_client, mut to_database) = (
        client.try_clone().expect("a socket"),
        database.try_clone().expect("a socket"),
    );
    let (noticed, asked) = (Arc::clone(&cutting), Arc::clone(&cut));
    thread::spawn(move || {
        let mut buffer = [0; 16 * 1024];
        while let Ok(read @ 1..) = from_client.read(&mut buffer) {
            let sent = &buffer[..read];
            if asked.is_due(sent) {
                noticed.store(true, Ordering::SeqCst);
            }
            if to_database.write_all(sent).is_err() {
                break;
            }
        }
    });

    let (mut from_database, mut to_client) = (database, client);
    thread::spawn(move || {
        let mut held = Vec::new();
        let mut completed = false;
        let mut buffer = [0; 16 * 1024];
        while let Ok(read @ 1..) = from_database.read(&mut buffer) {
            if !cutting.load(Ordering::SeqCst) {
                if to_client.write_all(&buffer[..read]).is_err() {
                    break;
                }
                continue;
            }
            held.extend_from_slice(&buffer[..read]);
            while let Some(length) = whole_message(&held) {
                let message: Vec<u8> = held.drain(..length).collect();
                completed |= message[0] == b'C';
                if message[0] == b'Z' && completed {
                    cut.done.fetch_add(1, Ordering::SeqCst);
                    let _ = to_client.shutdown(Shutdown::Both);
                    let _ = from_database.shutdown(Shutdown::Both);
                    return;
                }
                if to_client.write_all(&message).is_err() {
                    return;
                }
            }
        }
    });
}

/// The length of the database's message at the start of `bytes`, once it is there whole: its kind, then its length
/// with itself counted.
fn whole_message(bytes: &[u8]) -> Option<usize> {
    let [_, a, b, c, d, ..] = bytes else { return None };
    let length = 1 + u32::from_be_bytes([*a, *b, *c, *d]) as usize;
    (bytes.len() >= length).then_some(length)
}
