//! Standard POP3 peers with literal wire data on either side of RETR.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::thread;

use transport::Login;
use transport::loopback::LOOPBACK_TIMEOUT;
use xmip_core_transport_pop3::{Client, session::Session};

#[test]
fn a_maildrop_without_extensions_supplies_the_final_line_ending() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    let server = thread::spawn(move || {
        let (mut socket, _) =
            transport::socket::accept_tcp(&listener, Some(LOOPBACK_TIMEOUT)).expect("accept");
        let mut reader = BufReader::new(socket.try_clone().expect("read side"));
        socket.write_all(b"+OK hello\r\n").expect("hello");
        loop {
            let mut line = String::new();
            assert_ne!(reader.read_line(&mut line).expect("command"), 0);
            let reply: &[u8] = match line.as_str() {
                "USER orders\r\n" | "PASS secret\r\n" => b"+OK\r\n",
                "CAPA\r\n" => b"-ERR unsupported\r\n",
                "RETR 1\r\n" => b"+OK\r\n..hello\r\n.\r\n",
                _ => b"-ERR unexpected command\r\n",
            };
            socket.write_all(reply).expect("reply");
            if line == "RETR 1\r\n" {
                break;
            }
        }
    });
    let login = Login {
        user: "orders".into(),
        password: "secret".into(),
    };
    let mut client = Client::connect(&address, &login, Some(LOOPBACK_TIMEOUT)).expect("open");
    assert_eq!(client.retrieve(1).expect("message"), b".hello\r\n");
    server.join().expect("server");
}

#[test]
fn a_standard_collector_gets_the_listed_octets_before_the_dot_line() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    let server = thread::spawn(move || {
        let messages = vec![vec![], b".one".to_vec(), b".two\r\n".to_vec()];
        let check = net::login::only("orders", "secret");
        Session::accept(&listener, messages, check, Some(LOOPBACK_TIMEOUT))
            .expect("accept")
            .serve()
            .expect("serve");
    });
    let mut socket =
        transport::socket::connect_tcp(&address, Some(LOOPBACK_TIMEOUT)).expect("open");
    let mut reader = BufReader::new(socket.try_clone().expect("read side"));
    for command in [
        "",
        "USER orders\r\n",
        "PASS secret\r\n",
        "LIST\r\n",
        "RETR 1\r\n",
        "RETR 2\r\n",
        "RETR 3\r\n",
        "QUIT\r\n",
    ] {
        socket.write_all(command.as_bytes()).expect("command");
        let mut reply = String::new();
        reader.read_line(&mut reply).expect("reply");
        assert!(reply.starts_with("+OK"));
        let expected = match command {
            "LIST\r\n" => "1 0\r\n2 6\r\n3 6\r\n.\r\n",
            "RETR 1\r\n" => ".\r\n",
            "RETR 2\r\n" => "..one\r\n.\r\n",
            "RETR 3\r\n" => "..two\r\n.\r\n",
            _ => continue,
        };
        let mut data = String::new();
        while !data.ends_with("\r\n.\r\n") && data != ".\r\n" {
            assert_ne!(reader.read_line(&mut data).expect("line"), 0);
        }
        assert_eq!(data, expected);
    }
    server.join().expect("server");
}
