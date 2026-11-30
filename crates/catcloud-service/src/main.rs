//! Entry point for `catcloud-service.exe` (Windows TUN Helper Service).

use catcloud_service::protocol::SERVICE_VERSION;
use std::process::ExitCode;

fn main() -> ExitCode {
    #[cfg(windows)]
    {
        // First-line DLL search-order hardening and OS error-dialog suppression before any load.
        catcloud_service::win_acl::harden_dll_search_order();
        catcloud_service::win_acl::suppress_os_error_dialogs();
        run_windows_cli()
    }

    #[cfg(not(windows))]
    {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if matches!(args.first().map(String::as_str), Some("--version" | "-V")) {
            println!("catcloud-service {SERVICE_VERSION}");
            return ExitCode::SUCCESS;
        }
        eprintln!("catcloud-service {SERVICE_VERSION} is only supported on Windows.");
        ExitCode::from(2)
    }
}

#[cfg(windows)]
fn run_windows_cli() -> ExitCode {
    use catcloud_service::{install, win_scm};
    use std::path::PathBuf;

    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.is_empty() {
        print_usage();
        return ExitCode::from(2);
    }

    // Hard-reject deprecated/forbidden `--source-service` flag anywhere in argv.
    if args.iter().any(|a| a == "--source-service") {
        eprintln!("error: --source-service is forbidden; --install always copies itself");
        return ExitCode::from(2);
    }

    match args[0].as_str() {
        "--version" | "-V" => {
            println!("catcloud-service {SERVICE_VERSION}");
            ExitCode::SUCCESS
        }
        "--help" | "-h" => {
            print_usage();
            ExitCode::SUCCESS
        }
        "--run-service" => {
            if args.len() != 1 {
                eprintln!("error: --run-service does not accept additional arguments");
                return ExitCode::from(2);
            }
            match win_scm::run_scm_service() {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--install" => {
            let mut source_mihomo: Option<PathBuf> = None;
            let mut user_sid: Option<String> = None;
            let mut result_nonce: Option<String> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--source-mihomo" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --source-mihomo");
                            return ExitCode::from(2);
                        };
                        source_mihomo = Some(PathBuf::from(val));
                    }
                    "--user-sid" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --user-sid");
                            return ExitCode::from(2);
                        };
                        user_sid = Some(val.clone());
                    }
                    "--result-nonce" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --result-nonce");
                            return ExitCode::from(2);
                        };
                        result_nonce = Some(val.clone());
                    }
                    other => {
                        eprintln!("error: unknown argument `{other}` for --install");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(mihomo) = source_mihomo else {
                eprintln!("error: --install requires --source-mihomo <path>");
                return ExitCode::from(2);
            };
            let Some(sid) = user_sid else {
                eprintln!("error: --install requires --user-sid <sid>");
                return ExitCode::from(2);
            };
            match install::run_install(&mihomo, &sid, result_nonce.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--sync-core" => {
            let mut source_mihomo: Option<PathBuf> = None;
            let mut result_nonce: Option<String> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--source-mihomo" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --source-mihomo");
                            return ExitCode::from(2);
                        };
                        source_mihomo = Some(PathBuf::from(val));
                    }
                    "--result-nonce" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --result-nonce");
                            return ExitCode::from(2);
                        };
                        result_nonce = Some(val.clone());
                    }
                    other => {
                        eprintln!("error: unknown argument `{other}` for --sync-core");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(mihomo) = source_mihomo else {
                eprintln!("error: --sync-core requires --source-mihomo <path>");
                return ExitCode::from(2);
            };
            match install::run_sync_core(&mihomo, result_nonce.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--uninstall" => {
            let mut result_file: Option<PathBuf> = None;
            let mut result_nonce: Option<String> = None;
            let mut i = 1usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--result-file" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --result-file");
                            return ExitCode::from(2);
                        };
                        result_file = Some(PathBuf::from(val));
                    }
                    "--result-nonce" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --result-nonce");
                            return ExitCode::from(2);
                        };
                        result_nonce = Some(val.clone());
                    }
                    other => {
                        eprintln!("error: unknown argument `{other}` for --uninstall");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            match install::run_uninstall(result_file.as_deref(), result_nonce.as_deref()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "--console-test-pipe" => {
            let Some(pipe_name) = args.get(1).cloned() else {
                eprintln!("error: --console-test-pipe requires <pipe_name>");
                return ExitCode::from(2);
            };
            let mut test_root: Option<PathBuf> = None;
            let mut user_sid: Option<String> = None;
            let mut i = 2usize;
            while i < args.len() {
                match args[i].as_str() {
                    "--test-root" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --test-root");
                            return ExitCode::from(2);
                        };
                        test_root = Some(PathBuf::from(val));
                    }
                    "--user-sid" => {
                        i += 1;
                        let Some(val) = args.get(i) else {
                            eprintln!("error: missing value for --user-sid");
                            return ExitCode::from(2);
                        };
                        user_sid = Some(val.clone());
                    }
                    other => {
                        eprintln!("error: unknown argument `{other}` for --console-test-pipe");
                        return ExitCode::from(2);
                    }
                }
                i += 1;
            }
            let Some(root) = test_root else {
                eprintln!("error: --console-test-pipe requires --test-root <dir>");
                return ExitCode::from(2);
            };
            let Some(sid) = user_sid else {
                eprintln!("error: --console-test-pipe requires --user-sid <sid>");
                return ExitCode::from(2);
            };
            match win_scm::run_console_test_pipe(&pipe_name, &root, &sid) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("error: unknown mode `{other}`");
            print_usage();
            ExitCode::from(2)
        }
    }
}

#[cfg(windows)]
fn print_usage() {
    eprintln!(
        "CatCloud Helper Service ({SERVICE_VERSION})\n\
         Usage:\n\
         \x20 catcloud-service --run-service\n\
         \x20 catcloud-service --install --source-mihomo <path> --user-sid <sid> [--result-nonce <32hex>]\n\
         \x20 catcloud-service --sync-core --source-mihomo <path> [--result-nonce <32hex>]\n\
         \x20 catcloud-service --uninstall [--result-nonce <32hex>] [--result-file <path>]\n\
         \x20 catcloud-service --console-test-pipe <pipe_name> --test-root <dir> --user-sid <sid>\n\
         \x20 catcloud-service --version"
    );
}
