// Copyright 2024 Toradex A.G.
// SPDX-License-Identifier: Apache-2.0

#![deny(clippy::unwrap_used)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::wildcard_imports)]
#![warn(clippy::print_stdout)]
#![warn(clippy::print_stderr)]

use std::{io::ErrorKind, time::Duration};

use dbus::ServiceEvent;
use log::*;

use eyre::Context;
use rumqttc::{
    tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer},
    ConnectionError,
};

mod dbus;
mod aktualizr;
mod rac;
mod utils;

use utils::{load_cert, load_private_key, parse_payload, read_device_id};

pub(crate) type Result<T> = std::result::Result<T, eyre::Report>;

async fn run() -> Result<()> {
    log::info!(
        "tzn-mqtt ({}; rustc-{}-{})",
        env!("VERGEN_GIT_SHA_SHORT"),
        env!("VERGEN_RUSTC_SEMVER"),
        env!("VERGEN_CARGO_TARGET_TRIPLE"),
    );

    let mqtt_hostname = std::env::var("TZN_MQTT_HOST").unwrap_or("mqtt.torizon.io".to_owned());
    let mqtt_port = std::env::var("TZN_MQTT_PORT").unwrap_or("8883".to_owned());

    let mqtt_keepalive_secs: u64 = std::env::var("TZN_MQTT_KEEPALIVE")
        .ok()
        .map(|v| v.parse())
        .transpose()
        .wrap_err("invalid TZN_MQTT_KEEPALIVE")?
        .unwrap_or(20);

    let mqtt_keepalive = Duration::from_secs(mqtt_keepalive_secs);

    let (device_id, client_config) = if cfg!(feature = "test_mode") {
        ("tzntestmqtt".to_owned(), None)
    } else {
        let client_cert_path =
            std::env::var("TZN_CLIENT_CERT").unwrap_or("/var/sota/import/client.pem".to_owned());
        let client_key_path =
            std::env::var("TZN_CLIENT_KEY").unwrap_or("/var/sota/import/pkey.pem".to_owned());

        let mut root_cert_store = rumqttc::tokio_rustls::rustls::RootCertStore::empty();
        let native_certs = rustls_native_certs::load_native_certs();
        for err in &native_certs.errors {
            warn!("error loading native root certificates: {err}");
        }
        if native_certs.certs.is_empty() && !native_certs.errors.is_empty() {
            eyre::bail!("could not load native root certificates");
        }
        let (added, ignored) = root_cert_store.add_parsable_certificates(native_certs.certs);
        debug!("loaded {added} native root certificates, ignored {ignored}");

        let client_cert = load_cert(&client_cert_path)?;
        let client_key = load_private_key(&client_key_path)?;

        let device_id = read_device_id(&client_cert)?;

        let client_config = rumqttc::tokio_rustls::rustls::ClientConfig::builder()
            .with_root_certificates(root_cert_store)
            .with_client_auth_cert(vec![client_cert], client_key)?;

        (device_id, Some(client_config))
    };

    if let Err(e) = utils::drop_privileges() {
        error!("Failed to drop privileges: {e}");
        std::process::exit(1);
    }

    info!("connecting to {device_id}@{mqtt_hostname}:{mqtt_port}");

    let mut mqttoptions = rumqttc::MqttOptions::new(
        &device_id,
        mqtt_hostname,
        mqtt_port
            .parse()
            .context("could not parse mqtt port number")?,
    );

    mqttoptions.set_keep_alive(mqtt_keepalive);

    if let Some(client_config) = client_config {
        mqttoptions.set_transport(rumqttc::Transport::tls_with_config(
            rumqttc::TlsConfiguration::Rustls(std::sync::Arc::new(client_config)),
        ));
    }

    let (mqtt_client, mut eventloop) = rumqttc::AsyncClient::new(mqttoptions, 10);

    mqtt_client
        .subscribe(
            format!("ota/commands/device/{device_id}/#"),
            rumqttc::QoS::AtLeastOnce,
        )
        .await?;

    let mut connecting = true;
    let mut connect_retry = 3;

    let aktualizr_tx = aktualizr::start().await?;
    let rac_tx = rac::start().await?;

    let listeners = [rac_tx, aktualizr_tx];
    // let listeners = vec![dbus_server_tx];

    loop {
        // The first time we try to connect we retry a few times because if the device was
        // never provisioned before, the server will reset the connection and the next connection
        // attempt will succeed
        let mqtt_event = match eventloop.poll().await {
            Ok(event) => {
                if connecting {
                    connecting = false;
                    info!("connected to mqtt");
                }

                event
            }
            Err(ConnectionError::Io(err))
                if err.kind() == ErrorKind::ConnectionAborted
                    && connecting
                    && connect_retry > 0 =>
            {
                connect_retry -= 1;
                warn!("server closed the connection, retrying");
                tokio::time::sleep(Duration::from_secs(3)).await;
                continue;
            }
            Err(err) => return Err(err.into()),
        };

        match mqtt_event {
            rumqttc::Event::Incoming(rumqttc::Packet::Publish(publish)) => {
                info!("received message: {:?}", publish);

                match parse_payload(&publish.payload) {
                    Ok((command, args)) => {
                        info!("command={}, args={}", command, args);

                        for listener in listeners.iter() {
                            let event = ServiceEvent {
                                command: command.clone(),
                                args: args.clone(),
                            };

                            if let Err(err) = listener.try_send(event) {
                                error!("could not send command to listener: {err:?}");
                            }
                        }
                    }
                    Err(err) => error!("could not parse payload as json: {:?}", err),
                }
            }
            msg => debug!("received from mqtt: {:?}", msg),
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let mut logger = pretty_env_logger::formatted_timed_builder();
    match std::env::var("RUST_LOG") {
        Ok(filters) => logger.parse_filters(&filters),
        Err(_) => logger.filter_module("tzn_mqtt", log::LevelFilter::Info),
    };
    logger.init();

    color_eyre::install().expect("could no initialize color_eyre");

    run().await.expect("could not run mqtt subscribe loop");
}
