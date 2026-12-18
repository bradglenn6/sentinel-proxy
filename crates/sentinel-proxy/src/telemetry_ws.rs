use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        Query, State,
    },
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use sentinel_core::telemetry::TelemetryRing;
use serde::Deserialize;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::time::interval;

use crate::{is_admin_authorized, AppState};

#[derive(Deserialize, Default)]
pub struct WsAuthQuery {
    pub token: Option<String>,
}

pub fn spawn_telemetry_aggregator(
    ring: Arc<TelemetryRing>,
    flush_interval_ms: u64,
    max_batch_size: usize,
) -> broadcast::Sender<Bytes> {
    let (tx, _) = broadcast::channel::<Bytes>(32);
    let tx_clone = tx.clone();

    tokio::spawn(async move {
        let mut ticker = interval(Duration::from_millis(flush_interval_ms));
        let mut batch = Vec::with_capacity(max_batch_size);

        loop {
            ticker.tick().await;
            ring.drain_batch(&mut batch);
            let dropped = ring.take_dropped_count();

            if batch.is_empty() && dropped == 0 {
                continue;
            }

            if tx_clone.receiver_count() == 0 {
                continue;
            }

            let raw_events: &[u8] = bytemuck::cast_slice(&batch);
            let mut buf = BytesMut::with_capacity(8 + raw_events.len());
            buf.put_u64_le(dropped);
            buf.put_slice(raw_events);

            let _ = tx_clone.send(buf.freeze());
        }
    });

    tx
}

pub async fn ws_telemetry_handler(
    ws: WebSocketUpgrade,
    headers: HeaderMap,
    Query(query): Query<WsAuthQuery>,
    State(state): State<Arc<AppState>>,
) -> impl IntoResponse {
    if !is_admin_authorized(&state, &headers, query.token.as_deref()) {
        return (StatusCode::UNAUTHORIZED, "Unauthorized SIEM stream").into_response();
    }

    let rx = state.telemetry_tx.subscribe();
    ws.on_upgrade(move |socket| handle_ws_client(socket, rx))
}

async fn handle_ws_client(socket: WebSocket, mut rx: broadcast::Receiver<Bytes>) {
    let (mut sender, mut receiver) = socket.split();

    loop {
        tokio::select! {
            msg = rx.recv() => {
                match msg {
                    Ok(frame) => {
                        if sender.send(Message::Binary(frame.to_vec())).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = receiver.next() => {
                match incoming {
                    Some(Ok(Message::Close(_))) | None => break,
                    _ => {}
                }
            }
        }
    }
}
