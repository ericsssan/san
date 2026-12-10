//! Negative fixture: san must emit ZERO findings.
//! socket2 addresses and sockets through the safe constructors.
use socket2::{Domain, SockAddr, Socket, Type};
use std::net::SocketAddr;

fn main() {
    let std_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let addr = SockAddr::from(std_addr);
    let sock = Socket::new(Domain::IPV4, Type::STREAM, None);
    println!("{} {:?} {}", addr.family(), addr.as_socket(), sock.is_ok());
    let _ = libc::AF_INET;
}
