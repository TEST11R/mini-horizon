#![forbid(unsafe_code)]

use mh_contracts::{DeploymentMode, CHECKPOINT};
use mh_sdk::Runtime;

fn main() {
    let runtime = Runtime::laboratory(DeploymentMode::Embedded);
    println!("checkpoint {CHECKPOINT}");
    println!("mode embedded");
    println!("anp-binding not-wired");
    println!("zero-permit {}", runtime.local_execution_permit());
    println!(
        "production-constructor {}",
        if Runtime::production().is_err() {
            "refused"
        } else {
            "unexpected"
        }
    );
    println!("register registers/milestones.json");
}
