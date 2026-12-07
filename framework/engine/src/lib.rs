// SPDX-License-Identifier: CC0-1.0

#![forbid(unsafe_code)]
//! The single shared engine: an `InMemoryEngine` holding one state value per type.
//!
//! Every service crate defines its own state struct and reaches it through
//! `engine.state::<MyState>()`. The handle wraps `Arc<Mutex<T>>`, so it can be held
//! across awaits (lock only for short, synchronous sections) and passed to
//! background tasks. One engine is built per emulator; two engines never share state,
//! which is what gives embedded mode its per-test isolation.
//!
//! Cross-service state (storage account keys that the authenticator needs, the ARM
//! resource store that data planes consult) is just another state type, owned by
//! the crate that defines it and reached the same way.

use parking_lot::{Mutex, MutexGuard};
use std::any::{Any, TypeId};
use std::collections::HashMap;
use std::sync::Arc;

/// Handle to one service's state. Clone-cheap.
pub struct ServiceState<T>(Arc<Mutex<T>>);

impl<T> Clone for ServiceState<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> ServiceState<T> {
    /// Lock the state for exclusive access. `parking_lot` locks are never poisoned,
    /// so a handler that panicked while holding the guard cannot wedge the service.
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0.lock()
    }
}

/// The shared engine. Reach a service's state through [`InMemoryEngine::state`],
/// never by building a second engine (its writes would be invisible to everyone).
pub struct InMemoryEngine {
    states: Mutex<HashMap<TypeId, Box<dyn Any + Send + Sync>>>,
    /// Free-form emulator-wide values (endpoint, tenant) set once at boot.
    settings: Mutex<HashMap<String, String>>,
    /// Shared singletons (the authenticator, the usage counters) that outlive
    /// [`InMemoryEngine::reset`].
    provided: Mutex<HashMap<TypeId, Arc<dyn Any + Send + Sync>>>,
}

impl InMemoryEngine {
    pub fn new() -> Self {
        Self {
            states: Mutex::new(HashMap::new()),
            settings: Mutex::new(HashMap::new()),
            provided: Mutex::new(HashMap::new()),
        }
    }

    /// Drop every service's state: every emulated resource is gone, as after a
    /// restart. Settings and provided singletons stay. Handlers must reach state
    /// through [`InMemoryEngine::state`] per request (never cache a handle across
    /// requests), or they keep writing to the dropped state.
    pub fn reset(&self) {
        self.states.lock().clear();
    }

    /// Install a shared singleton.
    pub fn provide<T: Send + Sync + 'static>(&self, value: Arc<T>) {
        self.provided.lock().insert(TypeId::of::<T>(), value);
    }

    /// A singleton installed with [`InMemoryEngine::provide`].
    pub fn get<T: Send + Sync + 'static>(&self) -> Option<Arc<T>> {
        let found = self.provided.lock().get(&TypeId::of::<T>()).cloned()?;
        found.downcast::<T>().ok()
    }

    /// Handle to the state of type `T`, initialised with `Default` on first touch.
    /// Construct-and-insert happens under one lock, so concurrent first touches
    /// always observe the same instance.
    pub fn state<T: Default + Send + 'static>(&self) -> ServiceState<T> {
        let mut map = self.states.lock();
        let arc = map
            .entry(TypeId::of::<T>())
            .or_insert_with(|| Box::new(Arc::new(Mutex::new(T::default()))))
            .downcast_ref::<Arc<Mutex<T>>>()
            .expect("type mismatch in engine state map")
            .clone();
        ServiceState(arc)
    }

    pub fn set_setting(&self, key: &str, value: impl Into<String>) {
        self.settings.lock().insert(key.to_string(), value.into());
    }

    pub fn setting(&self, key: &str) -> Option<String> {
        self.settings.lock().get(key).cloned()
    }
}

impl Default for InMemoryEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for InMemoryEngine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InMemoryEngine").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct A {
        n: u32,
    }
    #[derive(Default)]
    struct B {
        s: String,
    }

    #[test]
    fn same_type_same_instance() {
        let e = InMemoryEngine::new();
        e.state::<A>().lock().n += 1;
        e.state::<A>().lock().n += 1;
        assert_eq!(e.state::<A>().lock().n, 2);
    }

    #[test]
    fn types_isolated_and_engines_isolated() {
        let e = InMemoryEngine::new();
        e.state::<A>().lock().n = 7;
        e.state::<B>().lock().s = "b".into();
        assert_eq!(e.state::<A>().lock().n, 7);
        assert_eq!(InMemoryEngine::new().state::<A>().lock().n, 0);
    }
}
