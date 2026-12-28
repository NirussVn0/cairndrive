pub mod auth;
pub mod backup;
pub mod cache;
pub mod drive;
pub mod drive_store;
pub mod mount;
pub mod repository;
pub mod runtime;

// Register for production when the Drive-backed namespace store consumes it.
#[cfg(test)]
mod namespace;
