use crate::cli::agent_diag::{cmd_agent_diag, cmd_agent_doctor};
use crate::cli::device_approval::{cmd_device_approve, cmd_device_deny, cmd_device_ls};
use crate::cli::doctor::cmd_doctor;
use crate::cli::join::cmd_join;
use crate::cli::local_state::{cmd_config, cmd_info, cmd_networks, cmd_peers, cmd_status};
use crate::cli::netcheck::cmd_agent_netcheck;
use crate::cli::peer_dial::cmd_peer_dial;
use crate::cli::task_client::{
    cmd_task_assign, cmd_task_confirm, cmd_task_ls, cmd_task_retry, print_task_usage,
};

pub(crate) fn dispatch(args: Vec<String>) {
    let cmd = args.first().map(String::as_str).unwrap_or("");

    // Internal command used by the agent to apply a staged self-update.
    // Deliberately not in the public command catalog / help text.
    if cmd == "__apply-update" {
        crate::cli::apply_update::cmd_apply_update(args.get(1).map(String::as_str));
        return;
    }

    // `meshlet agent diag [--peers]`: a level-2 subcommand.
    if cmd == "agent" {
        let sub = args.get(1).map(String::as_str).unwrap_or("");
        match sub {
            "diag" => {
                let show_peers = args.iter().any(|arg| arg == "--peers");
                cmd_agent_diag(show_peers);
            }
            "doctor" => cmd_agent_doctor(),
            "netcheck" => {
                let rest: Vec<String> = args.iter().skip(2).cloned().collect();
                cmd_agent_netcheck(&rest);
            }
            other => {
                eprintln!("error: unknown agent subcommand '{other}'");
                std::process::exit(1);
            }
        }
        return;
    }

    // `meshlet peer dial [<node>]`: a level-2 subcommand.
    if cmd == "peer" {
        let sub = args.get(1).map(String::as_str).unwrap_or("");
        match sub {
            "dial" => cmd_peer_dial(args.get(2).map(String::as_str)),
            other => {
                eprintln!("error: unknown peer subcommand '{other}'");
                eprintln!();
                print_usage();
                std::process::exit(1);
            }
        }
        return;
    }

    // `meshlet task <sub>` (MT-003): the CLI surface of the console task queue.
    if cmd == "task" {
        let sub = args.get(1).map(String::as_str).unwrap_or("");
        let rest: Vec<String> = args.iter().skip(2).cloned().collect();
        match sub {
            "assign" => cmd_task_assign(&rest),
            "ls" | "list" => cmd_task_ls(&rest),
            "confirm" => cmd_task_confirm(&rest),
            "retry" => cmd_task_retry(&rest),
            // `meshlet task` / `--help`: task-domain usage (narrower than the global help).
            "help" | "--help" | "-h" | "" => print_task_usage(),
            other => {
                eprintln!("error: unknown task subcommand '{other}'");
                eprintln!();
                print_task_usage();
                std::process::exit(1);
            }
        }
        return;
    }

    // `meshlet device <sub>`: the console approval queue on the CLI, so a
    // script or agent can approve a pending enrollment without a browser.
    if cmd == "device" {
        let sub = args.get(1).map(String::as_str).unwrap_or("");
        let rest: Vec<String> = args.iter().skip(2).cloned().collect();
        match sub {
            "ls" | "list" => cmd_device_ls(&rest),
            "approve" => cmd_device_approve(&rest),
            "deny" => cmd_device_deny(&rest),
            other => {
                eprintln!("error: unknown device subcommand '{other}'");
                eprintln!("expected: ls | approve | deny");
                std::process::exit(1);
            }
        }
        return;
    }

    match cmd {
        "info" => cmd_info(),
        "status" => cmd_status(),
        "peers" => cmd_peers(),
        "networks" => cmd_networks(),
        "join" => cmd_join(args.get(1).map(String::as_str)),
        "config" => cmd_config(),
        "doctor" => cmd_doctor(&args[1..]),
        "update" => crate::cli::update::cmd_update(&args[1..]),
        "release-sign" => crate::cli::release_sign::cmd_release_sign(&args[1..]),
        "version" | "--version" | "-V" => {
            println!("meshlet-cli {}", meshlet_domain::build_version());
        }
        "help" | "--help" | "-H" | "" => print_usage(),
        other => {
            eprintln!("error: unknown command '{other}'");
            eprintln!();
            print_usage();
            std::process::exit(1);
        }
    }
}

pub(crate) fn print_usage() {
    // R-TRAY-1: help text comes from the command catalog (single source of truth),
    // shared with the tray's "commands" area — new commands land in both, no drift.
    print!(
        "{}",
        meshlet_commands::usage_text(env!("CARGO_PKG_VERSION"))
    );
}
