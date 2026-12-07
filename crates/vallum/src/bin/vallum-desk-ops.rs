// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]

use std::process::ExitCode;

use clap::Parser as _;
use vallum::desk_ops::{production_policy, run, DeskOpsArgs};

fn main() -> ExitCode {
    let args = DeskOpsArgs::parse();
    match run(&args, &production_policy()) {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(error) => {
            eprintln!("vallum-desk-ops: {error}");
            ExitCode::from(2)
        }
    }
}
