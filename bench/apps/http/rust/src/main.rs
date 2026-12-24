#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Bytes, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use tokio::net::TcpSocket;
use tokio::runtime::Builder;

static ACCOUNTS: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];
static REGIONS: [AtomicU64; 64] = [const { AtomicU64::new(0) }; 64];

#[derive(Deserialize)]
struct Usage {
    account: usize,
    region: usize,
    units: u64,
}

#[derive(Serialize)]
struct Totals {
    account: usize,
    region: usize,
    account_units: u64,
    region_units: u64,
}

fn update(body: &[u8]) -> Option<Bytes> {
    // Serde also accepts a positional array for a named struct.
    if !body.trim_ascii_start().starts_with(b"{") {
        return None;
    }
    let Usage {
        account,
        region,
        units,
    } = serde_json::from_slice(body).ok()?;
    if !(1..=64).contains(&account)
        || !(1..=64).contains(&region)
        || !(1..=1_000_000).contains(&units)
    {
        return None;
    }
    let totals = Totals {
        account,
        region,
        account_units: ACCOUNTS[account - 1].fetch_add(units, Relaxed) + units,
        region_units: REGIONS[region - 1].fetch_add(units, Relaxed) + units,
    };
    Some(serde_json::to_vec(&totals).unwrap().into())
}

async fn usage(req: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let route = req.method() == Method::POST && req.uri() == "/usage";
    let totals = match Limited::new(req.into_body(), 1024).collect().await {
        Ok(body) if route => update(&body.to_bytes()),
        _ => None,
    };
    let (status, body) = match totals {
        Some(bytes) => (StatusCode::OK, bytes),
        None => (StatusCode::BAD_REQUEST, Bytes::from_static(b"{}")),
    };
    Ok(Response::builder()
        .status(status)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(body))
        .unwrap())
}

async fn serve() -> io::Result<()> {
    let socket = TcpSocket::new_v4()?;
    socket.bind((Ipv4Addr::LOCALHOST, 0).into())?;
    let listener = socket.listen(4096)?;
    println!("PORT {}", listener.local_addr()?.port());
    io::stdout().flush()?;
    loop {
        let (stream, _) = listener.accept().await?;
        stream.set_nodelay(true)?;
        tokio::spawn(async move {
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service_fn(usage))
                .await;
        });
    }
}

fn main() -> io::Result<()> {
    let workers = std::env::args()
        .nth(1)
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|n| (1..=256).contains(n))
        .expect("expected 1 to 256 workers");
    let runtime = Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_io()
        .build()?;
    runtime.block_on(runtime.spawn(serve()))?
}
