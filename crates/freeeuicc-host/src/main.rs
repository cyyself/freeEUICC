//! freeeuicc: a software eUICC (GSMA SGP.22, with the SGP.26 test PKI) on this
//! computer.  See `freeeuicc --help`.

use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::ExitCode;

use freeeuicc::platform::Level;
use freeeuicc_host::vpcd::{self, Allow, Mode};
use freeeuicc_host::{card_info, handle_signals, shell, Card, NewIdentity, Options};

const USAGE: &str = "\
freeeuicc: a software eUICC (GSMA SGP.22) with the SGP.26 test PKI

usage: freeeuicc [options] <command>

commands:
  init                 make the card (if its state directory is new) and show its EID
  info                 its EID, identity and profiles
  vpcd [HOST[:PORT]]   the card in a PC/SC virtual reader: connect to vsmartcard's vpcd
                       (default localhost:35963); PC/SC LPAs such as lpac then use it
  vpcd --listen [ADDRESS:]PORT --allow ADDRESS[,ADDRESS...] | --allow-any
                       wait for a reader that connects (vsmartcard's reversed mode): an
                       esp32-euicc board's relay, whose phone then uses this card
  shell                APDUs as lines of hex on standard input (RESET, IF <n>, EID, ...)

options:
  --state DIR          the card's state (default $FREEEUICC_STATE, else
                       ~/.local/share/freeeuicc); it holds the card's keys
  --sgp26              a new card gets the built-in SGP.26 test identity (its EID and keys
                       are published) instead of an EID of its own under the SGP.26 EUM
  --default-dp ADDR    the default SM-DP+ address of a new card
  -v, -vv              the card's log: info, debug (default: warnings)
  -q                   errors only
  -h, --help           this help
";

struct Args {
    options: Options,
    command: String,
    rest: Vec<String>,
}

fn parse() -> Result<Args, String> {
    let mut options = Options {
        state: freeeuicc_host::default_state_dir(),
        identity: NewIdentity::Own,
        default_dp: String::new(),
        log: Level::Warn,
    };
    let mut command = None;
    let mut rest = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        if command.is_some() {
            rest.push(a);
            continue;
        }
        match a.as_str() {
            "-h" | "--help" => {
                print!("{USAGE}");
                std::process::exit(0);
            }
            "--state" => options.state = PathBuf::from(args.next().ok_or("--state: a directory")?),
            "--sgp26" => options.identity = NewIdentity::Sgp26,
            "--default-dp" => options.default_dp = args.next().ok_or("--default-dp: an address")?,
            "-v" => options.log = Level::Info,
            "-vv" => options.log = Level::Debug,
            "-q" => options.log = Level::Error,
            s if s.starts_with('-') => return Err(format!("unknown option {s}")),
            s => command = Some(s.to_string()),
        }
    }
    let command = command.ok_or("no command (freeeuicc --help)")?;
    Ok(Args { options, command, rest })
}

fn open(options: &Options) -> Result<Card, String> {
    let card = Card::open(options).map_err(|e| e.to_string())?;
    if card.created() {
        eprintln!("freeeuicc: new card in {}, EID {}", options.state.display(), card.eid());
    }
    Ok(card)
}

fn log(line: &str) {
    eprintln!("freeeuicc: {line}");
}

/// The arguments of `vpcd`: a host to connect to, or --listen and --allow.
fn vpcd_mode(rest: &[String]) -> Result<Mode, String> {
    let (mut listen, mut allow, mut host) = (None, None, None);
    let mut it = rest.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--listen" => {
                let l = it.next().ok_or("--listen: [ADDRESS:]PORT")?;
                let addr = match l.parse::<u16>() {
                    Ok(port) => SocketAddr::from(([0, 0, 0, 0], port)),
                    Err(_) => l.parse().map_err(|_| format!("--listen {l}: not [ADDRESS:]PORT"))?,
                };
                listen = Some(addr);
            }
            "--allow" => {
                let list = it.next().ok_or("--allow: addresses")?;
                let ips: Result<Vec<IpAddr>, _> = list.split(',').map(|s| s.trim().parse()).collect();
                allow = Some(Allow::Only(ips.map_err(|_| format!("--allow {list}: not addresses"))?));
            }
            "--allow-any" => allow = Some(Allow::Any),
            s if s.starts_with('-') => return Err(format!("vpcd: unknown option {s}")),
            s => host = Some(s.to_string()),
        }
    }
    match (listen, host) {
        (Some(_), Some(_)) => Err(String::from("vpcd: a host to connect to, or --listen, not both")),
        (Some(addr), None) => {
            let allow = allow.ok_or("vpcd --listen: --allow ADDRESS,... (the readers), or --allow-any")?;
            Ok(Mode::Listen { addr, allow })
        }
        (None, host) => {
            if allow.is_some() {
                return Err(String::from("vpcd: --allow goes with --listen"));
            }
            Ok(Mode::Connect(match host {
                None => format!("localhost:{}", vpcd::PORT),
                Some(h) if h.contains(':') => h,
                Some(h) => format!("{h}:{}", vpcd::PORT),
            }))
        }
    }
}

fn run(args: Args) -> Result<(), String> {
    let Args { mut options, command, rest } = args;
    match command.as_str() {
        "init" => {
            let card = open(&options)?;
            println!("{}", card.eid());
        }
        "info" => {
            options.log = options.log.max(Level::Info);
            let card = open(&options)?;
            let info = card_info(&options.state);
            println!("EID         {}", card.eid());
            let identity = match info.as_ref().map(|i| i.identity) {
                Some(NewIdentity::Own) => "its own, under the SGP.26 test EUM",
                Some(NewIdentity::Sgp26) => "the SGP.26 test eUICC's",
                None => "?",
            };
            println!("identity    {identity}");
            println!("default SM-DP+ (factory) {}", info.map(|i| i.default_dp).unwrap_or_default());
            println!("state       {}", options.state.display());
            card.log_status();
        }
        "shell" => {
            let mut card = open(&options)?;
            let stdin = io::stdin();
            shell::run(&mut card, stdin.lock(), io::stdout().lock()).map_err(|e| e.to_string())?;
        }
        "vpcd" => {
            let mode = vpcd_mode(&rest)?;
            handle_signals();
            let mut card = open(&options)?;
            vpcd::run(&mut card, &mode, log).map_err(|e| e.to_string())?;
        }
        c => return Err(format!("unknown command {c} (freeeuicc --help)")),
    }
    Ok(())
}

fn main() -> ExitCode {
    match parse().and_then(run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("freeeuicc: {e}");
            ExitCode::FAILURE
        }
    }
}
