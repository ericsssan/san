//! Negative fixture: san must emit ZERO findings.
//! Installing a logger and max level through the synchronised setters.
struct MyLogger;

impl log::Log for MyLogger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, _: &log::Record) {}
    fn flush(&self) {}
}

static MY_LOGGER: MyLogger = MyLogger;

fn main() {
    let ok = log::set_logger(&MY_LOGGER).is_ok();
    log::set_max_level(log::LevelFilter::Info);
    log::info!("installed: {ok}");
}
