use anyhow::Result;

fn main() -> Result<()> {
    println!("Host starting…");

    let wasm_path = "host/src/agent_template.wasm";
    if std::path::Path::new(wasm_path).exists() {
        println!("Loading WASM: {wasm_path}");
        run_wasm(wasm_path)?;
    } else {
        println!("(skip) {wasm_path} not found. Build plugin first.");
    }

    Ok(())
}

#[allow(dead_code)]
fn run_wasm(path: &str) -> Result<()> {
    use wasmtime::{Engine, Instance, Module, Store};

    let engine = Engine::default();
    let module = Module::from_file(&engine, path)?;
    let mut store = Store::new(&engine, ());
    let instance = Instance::new(&mut store, &module, &[])?;
    let run = instance.get_typed_func::<(), ()>(&mut store, "run")?;
    run.call(&mut store, ())?;
    Ok(())
}
