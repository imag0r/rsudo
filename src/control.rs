//! Request admission, shared between the recovered service and the offline tests.
use std::fs::File;
use std::io;

use crate::auth::{Cache, ClientIdentity, Grant, Revocations, client_identity};
use crate::protocol::{self, Action, ErrorKind, Ready, Request, Response, RunRequest};
use crate::{audit, platform};

pub(crate) fn serve(
    mut pipe: File,
    revocations: &Revocations,
    mut run: impl FnMut(&mut File, Grant<'_>, RunRequest) -> io::Result<()>,
) -> io::Result<()> {
    // Never put this state in the service, an SID-indexed map, or a worker pool.
    // A persistent client may reuse its own connection; a new connection must
    // authenticate independently, including when the same executable opens it.
    let mut session = Cache::new(revocations);
    loop {
        let request: Request = match protocol::read_frame(&mut pipe) {
            Ok(request) => request,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
                ) =>
            {
                return Ok(());
            }
            Err(e) => return Err(e),
        };
        if request.version != protocol::VERSION {
            return reply_error(
                &mut pipe,
                io::Error::new(io::ErrorKind::InvalidData, "unsupported broker protocol"),
            );
        }
        // Impersonate only after ReadFile: named pipes identify the writer of
        // the last message read. Check both halves before using cached authority.
        let requester = match client_identity(&pipe) {
            Ok(id) => id,
            Err(e) => return reply_error(&mut pipe, e),
        };
        protocol::write_frame(
            &mut pipe,
            &Ready {
                version: protocol::VERSION,
            },
        )?;
        let password = protocol::read_password(&mut pipe)?;
        let writer = match client_identity(&pipe) {
            Ok(id) => id,
            Err(e) => return reply_error(&mut pipe, e),
        };
        if requester.key != writer.key {
            return reply_error(
                &mut pipe,
                io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "pipe writer changed during request",
                ),
            );
        }
        let action = request.action;
        if matches!(action, Action::Run(_) | Action::Validate)
            && let Err(e) = platform::check_broker_policy()
        {
            session.invalidate();
            return reply_error(&mut pipe, e);
        }
        let authentication = (matches!(action, Action::Run(_) | Action::Validate)
            && password.len() > 1)
            .then(|| session.authenticate(&writer, &password));
        drop(password);
        if let Some(result) = authentication {
            // Explicit credentials must succeed even if a prior grant exists.
            if let Err(e) = result {
                audit::record("authentication rejected", &writer.display, None);
                session.invalidate();
                return reply_error(&mut pipe, e);
            }
            audit::record("authenticated", &writer.display, None);
        }
        let reply = match action {
            Action::Status => status(&mut session, &writer),
            Action::Invalidate => {
                session.invalidate();
                Response::Invalidated
            }
            action => match session.get(&writer) {
                None => Response::NeedPassword {
                    user: writer.display,
                },
                Some(grant) => match action {
                    Action::Validate => Response::Authorized {
                        user: grant.user.clone(),
                        expires_in: grant.expires_in(),
                    },
                    Action::Run(request) => {
                        // The backend consumes the grant at the admission point;
                        // it must not retain it while waiting on the client.
                        run(&mut pipe, grant, request)?;
                        continue;
                    }
                    _ => unreachable!(),
                },
            },
        };
        protocol::write_frame(&mut pipe, &reply)?;
    }
}

fn status(session: &mut Cache<'_>, id: &ClientIdentity) -> Response {
    let grant = session.get(id);
    Response::Status {
        user: id.display.clone(),
        authorized: grant.is_some(),
        expires_in: grant.as_ref().map_or(0, |g| g.expires_in()),
    }
}

pub(crate) fn reply_error(connection: impl io::Write, error: io::Error) -> io::Result<()> {
    let kind = match error.kind() {
        io::ErrorKind::PermissionDenied => ErrorKind::PermissionDenied,
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData => ErrorKind::InvalidInput,
        io::ErrorKind::NotFound => ErrorKind::NotFound,
        _ => ErrorKind::Other,
    };
    protocol::write_frame(
        connection,
        &Response::Error {
            kind,
            message: error.to_string(),
        },
    )
}
