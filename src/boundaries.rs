use std::io;
use std::thread;

use crate::auth::Revocations;
use crate::control;
use crate::pipe::{self, Direction, Server};
use crate::protocol::{self, Action, Ready, Request, Response, RunRequest, VERSION};

#[test]
fn unauthenticated_connection_can_query_and_revoke_but_cannot_validate() -> io::Result<()> {
    let name = pipe::random_name("admission-test")?;
    let server = Server::private(&name, Direction::Duplex)?;
    thread::scope(|scope| -> io::Result<()> {
        let worker = scope.spawn(move || {
            control::serve(server.connect()?, &Revocations::default(), |_, _, _| {
                panic!("unauthenticated request reached executable backend")
            })
        });
        let mut stream = pipe::connect_data(&name, Direction::Duplex, 1_000)?;
        let mut exchange = |action| -> io::Result<Response> {
            protocol::write_frame(
                &mut stream,
                &Request {
                    version: VERSION,
                    action,
                },
            )?;
            let ready: Ready = protocol::read_frame(&mut stream)?;
            assert_eq!(ready.version, VERSION);
            // Empty password frame: no password is used by this test.
            std::io::Write::write_all(&mut stream, &0u32.to_le_bytes())?;
            protocol::read_frame(&mut stream)
        };
        assert!(matches!(
            exchange(Action::Status)?,
            Response::Status {
                authorized: false,
                ..
            }
        ));
        assert!(matches!(
            exchange(Action::Validate)?,
            Response::NeedPassword { .. }
        ));
        assert!(matches!(
            exchange(Action::Run(RunRequest {
                client_pid: 0,
                program: std::env::current_exe()?,
                args: Vec::new(),
                cwd: std::env::current_dir()?,
                stdin: None,
                stdout: None,
                stderr: None,
                new_console: false,
                background: false,
            }))?,
            Response::NeedPassword { .. }
        ));
        assert_eq!(exchange(Action::Invalidate)?, Response::Invalidated);
        drop(stream);
        worker.join().unwrap()?;
        Ok(())
    })
}

#[test]
fn old_protocol_is_rejected_without_waiting_for_a_password() -> io::Result<()> {
    let name = pipe::random_name("version-test")?;
    let server = Server::private(&name, Direction::Duplex)?;
    thread::scope(|scope| -> io::Result<()> {
        let worker = scope.spawn(move || {
            control::serve(server.connect()?, &Revocations::default(), |_, _, _| {
                panic!("unsupported protocol reached executable backend")
            })
        });
        let mut stream = pipe::connect_data(&name, Direction::Duplex, 1_000)?;
        protocol::write_frame(
            &mut stream,
            &Request {
                version: VERSION - 1,
                action: Action::Validate,
            },
        )?;
        assert!(matches!(
            protocol::read_frame::<Response>(&mut stream)?,
            Response::Error {
                kind: protocol::ErrorKind::InvalidInput,
                ..
            }
        ));
        worker.join().unwrap()?;
        Ok(())
    })
}
