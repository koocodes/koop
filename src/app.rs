use std::sync::Arc;

use anyhow::{Error, Result};
use axum::Router;
use tokio::net::TcpListener;

use crate::{config, internal, proxy};
use crate::cli;

pub struct App {
    pub(crate) config: Arc<config::Config>,
    router: Router,
}

pub enum Mode {
    Serve,
    Check
}

impl App {
    pub fn new(config: config::Config, mode: Mode) -> Result<Self, Error> {
        let config = Arc::new(config);
        let state = AppState {
            config: config.clone(),
        };
        let router = Router::new()
            .nest(internal::PREFIX, internal::router())
            .merge(proxy::router())
            .with_state(state);

        Ok(App { config, router })
    }

    pub async fn serve(self) -> Result<(), Error> {
        let listener =
            TcpListener::bind((self.config.listen_host.as_str(), self.config.listen_port)).await?;
        println!("listening on http://{}", listener.local_addr()?);

        axum::serve(listener, self.router)
            .with_graceful_shutdown(shutdown_signal())
            .await?;

        Ok(())
    }
}

#[derive(Clone)]
pub(crate) struct AppState {
    config: Arc<config::Config>,
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {}
        () = terminate => {}
    }

    println!("shutdown signal received; draining active connections");
}
