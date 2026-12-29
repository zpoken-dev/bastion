//! `bastiond` binary. The server itself is in the library (`bastiond::run_from_args`).

use mimalloc::MiMalloc;

#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;

fn main() -> anyhow::Result<()> {
    bastiond::run_from_args(std::env::args_os())
}
