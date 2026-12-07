// SPDX-License-Identifier: CC0-1.0

#![forbid(unsafe_code)]
//! Router: assembles every service crate into the multi-service emulator.
//!
//! `build_router(engine)` returns the `MultiServiceRouter` both the binary and the
//! embedded facade serve. Each service is constructed from the single shared engine
//! and mounted on the routes it claims.
//!
//! Cross-service tests live in `tests/all/<name>.rs`.

use emulator_server::MultiServiceRouter;
use std::sync::Arc;

pub use emulator_server;
pub use engine::InMemoryEngine;

pub fn new_engine() -> Arc<InMemoryEngine> {
    Arc::new(InMemoryEngine::new())
}

/// Assemble the router with a fresh in-memory certificate authority.
pub fn build_router(engine: Arc<InMemoryEngine>) -> MultiServiceRouter {
    let router = MultiServiceRouter::new(engine);
    mount_services(router)
}

/// Assemble the router with a given certificate authority (the binary loads the
/// persisted one from the emulator home).
pub fn build_router_with_ca(
    engine: Arc<InMemoryEngine>,
    ca: Arc<emulator_server::tls::CertificateAuthority>,
) -> MultiServiceRouter {
    let router = MultiServiceRouter::with_ca(engine, ca);
    mount_services(router)
}

fn mount_services(mut router: MultiServiceRouter) -> MultiServiceRouter {
    let engine = router.engine().clone();
    let _ = &engine;
    // SERVICES-BEGIN
    router.register_service(service_appconfig::Service::new(engine.clone()));
    router.register_service(service_arm::Service::new(engine.clone()));
    router.register_service(service_blob::Service::new(engine.clone()));
    router.register_service(service_cosmos::Service::new(engine.clone()));
    router.register_service(service_eventgrid::Service::new(engine.clone()));
    router.register_service(service_identity::Service::new(engine.clone()));
    router.register_service(service_keyvault::Service::new(engine.clone()));
    router.register_service(service_queue::Service::new(engine.clone()));
    router.register_service(service_servicebus::Service::new(engine.clone()));
    router.register_service(service_table::Service::new(engine.clone()));
    // SERVICES-END
    router
}
