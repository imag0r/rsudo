use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::windows::io::AsRawHandle;
use std::path::PathBuf;
use std::ptr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_OPERATION_ABORTED, ERROR_PIPE_NOT_CONNECTED,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

use crate::pipe::{Direction, Server, VerifiedBroker, random_bytes, random_name, verify_proof};
use crate::protocol::{
    Action, Channel, Request, Response, RunRequest, VERSION, empty_password, password_from_string,
};

const STREAM_TIMEOUT: Duration = Duration::from_secs(10);
const STREAM_POLL: Duration = Duration::from_millis(10);
const RUNNING: u8 = 0;
const EXITED: u8 = 1;
const ABORTED: u8 = 2;

type Worker = JoinHandle<io::Result<()>>;

pub(crate) fn run(
    program: PathBuf,
    args: &[OsString],
    new_console: bool,
    background: bool,
    no_input: bool,
) -> io::Result<i32> {
    let mut broker = VerifiedBroker::connect(5_000).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("cannot reach the installed rsudo service: {error}"),
        )
    })?;
    let probe = Request {
        version: VERSION,
        action: Action::Validate,
    };
    let empty = empty_password();
    broker.send_request(&probe, &empty)?;
    let password = match broker.read_response()? {
        Response::Authorized { .. } => empty,
        Response::NeedPassword { user } => {
            // rpassword opens the controlling console, not redirected streams.
            password_from_string(rpassword::prompt_password(format!(
                "Windows password for {user:?} to run {program:?}: "
            ))?)
        }
        other => return Err(response_error(other)),
    };

    let mut request = Request {
        version: VERSION,
        action: Action::Run(RunRequest {
            program,
            args: args.to_vec(),
            cwd: std::env::current_dir()?,
            stdin: None,
            stdout: None,
            stderr: None,
            new_console,
            background,
            client_pid: 0,
        }),
    };
    let streams = Streams::attach(&mut request, no_input)?;
    broker.send_request(&request, &password)?;
    drop(password);
    match broker.read_response()? {
        Response::Started { .. } => {}
        other => return Err(response_error(other)),
    }
    match broker.read_response()? {
        Response::Exited { code } => {
            if let Some(streams) = streams {
                let forwarded = streams.finish();
                if code == 0 {
                    forwarded?;
                }
            }
            Ok(code)
        }
        other => Err(response_error(other)),
    }
}

fn response_error(response: Response) -> io::Error {
    match response {
        Response::Error { kind, message } => io::Error::new(kind.io(), message),
        Response::NeedPassword { .. } => io::Error::new(
            io::ErrorKind::PermissionDenied,
            "broker requires your Windows account password",
        ),
        _ => io::Error::new(io::ErrorKind::InvalidData, "unexpected broker response"),
    }
}

#[derive(Clone, Copy)]
enum Stream {
    Stdin,
    Stdout,
    Stderr,
}

struct Streams {
    state: Arc<AtomicU8>,
    workers: [Option<Worker>; 3],
}

impl Streams {
    fn attach(request: &mut Request, no_input: bool) -> io::Result<Option<Self>> {
        let Action::Run(request) = &mut request.action else {
            unreachable!();
        };
        if request.new_console {
            return Ok(None);
        }
        let mut streams = Self {
            state: Arc::new(AtomicU8::new(RUNNING)),
            workers: [None, None, None],
        };
        if !no_input {
            request.stdin = Some(streams.listen(Stream::Stdin)?);
        }
        request.stdout = Some(streams.listen(Stream::Stdout)?);
        request.stderr = Some(streams.listen(Stream::Stderr)?);
        Ok(Some(streams))
    }

    fn listen(&mut self, stream: Stream) -> io::Result<Channel> {
        let name = random_name(match stream {
            Stream::Stdin => "stdin",
            Stream::Stdout => "stdout",
            Stream::Stderr => "stderr",
        })?;
        let proof = random_bytes()?;
        let server = Server::private(&name, Direction::Duplex)?;
        let state = Arc::clone(&self.state);
        self.workers[stream as usize] = Some(thread::Builder::new().spawn(move || {
            let pipe = server.connect_until(STREAM_TIMEOUT)?;
            // Started names the child, not the helper opening these pipes.
            // Authenticate the helper before touching either local stream.
            if !accept_proof(&pipe, &proof, &state)? {
                return Ok(());
            }
            match stream {
                Stream::Stdin => forward_input(pipe, &state),
                Stream::Stdout => forward_output(pipe, &state, io::stdout()),
                Stream::Stderr => forward_output(pipe, &state, io::stderr()),
            }
        })?);
        Ok(Channel { name, proof })
    }

    fn finish(mut self) -> io::Result<()> {
        self.state.store(EXITED, Ordering::Release);
        let [input, stdout, stderr] = &mut self.workers;
        // Terminal stdin may be waiting for a line indefinitely. It must not
        // hold up the exit status, even if the device cannot cancel its read.
        if let Some(input) = input {
            interrupt(input);
        }
        let outputs = [stdout.take().unwrap(), stderr.take().unwrap()];
        for output in &outputs {
            output.thread().unpark();
        }
        let [stdout, stderr] = outputs;
        let result = join(stdout).and(join(stderr));
        match input.take().filter(Worker::is_finished).map(join) {
            // A completed cancellation is normal when the command has exited.
            Some(Err(error)) if error.raw_os_error() == Some(ERROR_OPERATION_ABORTED as i32) => {
                result
            }
            Some(forwarded) => result.and(forwarded),
            None => result,
        }
    }
}

impl Drop for Streams {
    fn drop(&mut self) {
        self.state.store(ABORTED, Ordering::Release);
        for worker in self.workers.iter().flatten() {
            interrupt(worker);
        }
    }
}

fn interrupt(worker: &Worker) {
    worker.thread().unpark();
    // SAFETY: the JoinHandle keeps the native thread handle alive. Cancellation
    // is best effort and we never wait for it on the abort path.
    unsafe { CancelSynchronousIo(worker.as_raw_handle()) };
}

fn join(worker: Worker) -> io::Result<()> {
    worker
        .join()
        .map_err(|_| io::Error::other("broker stream worker panicked"))?
}

// Each server handle has one reader and isn't shared with any other worker.
// Peeking lets that reader avoid blocking before proof or after child exit.
fn available(pipe: &File) -> io::Result<Option<usize>> {
    let mut bytes = 0;
    // SAFETY: pipe is live and `bytes` receives the only requested output.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut bytes,
            ptr::null_mut(),
        )
    } != 0
    {
        return Ok(Some(bytes as usize));
    }
    let error = io::Error::last_os_error();
    if disconnected(&error) {
        Ok(None)
    } else {
        Err(error)
    }
}

fn disconnected(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error().map(|code| code as u32),
        Some(ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED)
    )
}

fn accept_proof(pipe: &File, proof: &[u8; 32], state: &AtomicU8) -> io::Result<bool> {
    let deadline = Instant::now() + STREAM_TIMEOUT;
    loop {
        let mode = state.load(Ordering::Acquire);
        if mode == ABORTED {
            return Ok(false);
        }
        match available(pipe)? {
            Some(bytes) if bytes >= proof.len() => {
                verify_proof(pipe, proof)?;
                return Ok(true);
            }
            None => break,
            Some(_) if mode == EXITED => break,
            Some(_) if Instant::now() >= deadline => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "timed out authenticating broker stream",
                ));
            }
            Some(_) => thread::park_timeout(STREAM_POLL),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "broker stream closed before authentication",
    ))
}

fn forward_input(mut pipe: File, state: &AtomicU8) -> io::Result<()> {
    let mut input = io::stdin().lock();
    let mut buf = [0; 8192];
    while state.load(Ordering::Acquire) == RUNNING {
        let read = input.read(&mut buf)?;
        if read == 0 || state.load(Ordering::Acquire) != RUNNING {
            break;
        }
        if let Err(error) = pipe.write_all(&buf[..read]) {
            return if disconnected(&error) {
                Ok(())
            } else {
                Err(error)
            };
        }
    }
    Ok(())
}

fn forward_output(mut pipe: File, state: &AtomicU8, mut output: impl Write) -> io::Result<()> {
    let mut buf = [0; 8192];
    let mut tail = None;
    loop {
        let mode = state.load(Ordering::Acquire);
        if mode == ABORTED {
            return Ok(());
        }
        let bytes = match tail {
            Some(bytes) => bytes,
            None => {
                let Some(bytes) = available(&pipe)? else {
                    return Ok(());
                };
                if mode == EXITED {
                    // The child has finished writing, but its descendants may
                    // still hold the pipe. Drain queued bytes without waiting
                    // for descendant output or for the last handle to close.
                    tail = Some(bytes);
                }
                bytes
            }
        };
        if bytes == 0 {
            if tail.is_some() {
                return Ok(());
            }
            thread::park_timeout(STREAM_POLL);
            continue;
        }
        let limit = buf.len().min(bytes);
        let read = pipe.read(&mut buf[..limit])?;
        if read == 0 {
            return Ok(());
        }
        output.write_all(&buf[..read])?;
        output.flush()?;
        if let Some(tail) = &mut tail {
            *tail -= read;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipe::{connect_data, send_proof};
    use std::sync::mpsc;

    #[test]
    fn exited_child_output_does_not_wait_for_inherited_pipe_to_close() -> io::Result<()> {
        let proof = [0x37; 32];
        let name = random_name("stdout")?;
        let server = Server::private(&name, Direction::Duplex)?;
        let mut peer = connect_data(&name, Direction::Duplex, 1_000)?;
        let pipe = server.connect_until(Duration::from_secs(1))?;
        send_proof(&peer, &proof)?;
        let payload = b"unterminated output\x00\xff";
        peer.write_all(payload)?;
        let (tx, rx) = mpsc::channel();
        let worker = thread::spawn(move || {
            let state = AtomicU8::new(EXITED);
            let mut output = Vec::new();
            let result = accept_proof(&pipe, &proof, &state)
                .and_then(|_| forward_output(pipe, &state, &mut output))
                .map(|()| output);
            let _ = tx.send(result);
        });
        let result = rx.recv_timeout(Duration::from_secs(1));
        drop(peer);
        worker.join().unwrap();
        assert_eq!(result.unwrap()?.as_slice(), payload);
        Ok(())
    }

    #[test]
    fn early_peer_close_preserves_proof_and_queued_output() -> io::Result<()> {
        let proof = [0x49; 32];
        let name = random_name("stderr")?;
        let server = Server::private(&name, Direction::Duplex)?;
        let mut peer = connect_data(&name, Direction::Duplex, 1_000)?;
        let pipe = server.connect_until(Duration::from_secs(1))?;
        send_proof(&peer, &proof)?;
        peer.write_all(b"last bytes")?;
        drop(peer);
        let state = AtomicU8::new(EXITED);
        assert!(accept_proof(&pipe, &proof, &state)?);
        let mut output = Vec::new();
        forward_output(pipe, &state, &mut output)?;
        assert_eq!(output.as_slice(), b"last bytes");
        Ok(())
    }

    #[test]
    fn stream_does_not_accept_another_channels_proof() -> io::Result<()> {
        let name = random_name("stdin")?;
        let server = Server::private(&name, Direction::Duplex)?;
        let peer = connect_data(&name, Direction::Duplex, 1_000)?;
        let pipe = server.connect_until(Duration::from_secs(1))?;
        send_proof(&peer, &[0x75; 32])?;
        let state = AtomicU8::new(RUNNING);
        let error = accept_proof(&pipe, &[0x15; 32], &state).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        Ok(())
    }
}
