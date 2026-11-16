use clap::Parser;

#[derive(Debug, Parser)]
#[command(name = "xradiusd", version, about = "Lua-scriptable RADIUS server")]
struct Cli {}

fn main() -> anyhow::Result<()> {
    let _cli = Cli::parse();
    Ok(())
}
