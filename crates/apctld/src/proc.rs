use std::collections::VecDeque;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::Child;
use tokio::sync::mpsc;

use crate::sys;

type Tail = Arc<Mutex<VecDeque<String>>>;

/// Where dnsmasq query-log lines go instead of the journal: (source, line).
#[derive(Clone)]
pub struct QuerySink {
    pub source: String,
    pub tx: mpsc::UnboundedSender<(String, String)>,
}

/// "dnsmasq[pid]: <serial> <ip>/<port> ..." lines from log-queries=extra.
fn is_query_log(line: &str) -> bool {
    let Some((prefix, body)) = line.split_once("]: ") else { return false };
    if !prefix.starts_with("dnsmasq[") {
        return false;
    }
    let mut it = body.split_whitespace();
    it.next().is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit())) && it.next().is_some_and(|s| s.contains('/'))
}

pub struct Managed {
    tag: String,
    child: Child,
    tail: Tail,
}

impl Managed {
    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    pub fn last_output(&self) -> String {
        let t = self.tail.lock().expect("tail lock");
        t.iter().rev().take(3).rev().cloned().collect::<Vec<_>>().join(" | ")
    }

    pub fn signal(&self, sig: i32) -> bool {
        match self.child.id() {
            Some(pid) => unsafe { libc::kill(pid as i32, sig) == 0 },
            None => false,
        }
    }

    pub async fn stop(mut self) {
        if let Some(pid) = self.child.id() {
            unsafe {
                libc::kill(pid as i32, libc::SIGTERM);
            }
            if tokio::time::timeout(Duration::from_secs(3), self.child.wait()).await.is_ok() {
                return;
            }
            log::warn!("{} did not exit on SIGTERM, killing", self.tag);
        }
        let _ = self.child.kill().await;
    }
}

fn spawn(
    prog: &str,
    args: &[&str],
    tag: &str,
    lines: Option<mpsc::UnboundedSender<String>>,
    queries: Option<QuerySink>,
) -> Result<Managed> {
    let mut cmd = sys::command(prog);
    cmd.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    unsafe {
        cmd.pre_exec(|| {
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
            Ok(())
        });
    }
    let mut child = cmd.spawn().with_context(|| format!("cannot run {prog} (is it installed?)"))?;
    let tail: Tail = Arc::new(Mutex::new(VecDeque::new()));
    forward(child.stdout.take().expect("piped"), tag.to_string(), tail.clone(), lines.clone(), queries.clone());
    forward(child.stderr.take().expect("piped"), tag.to_string(), tail.clone(), lines, queries);
    Ok(Managed { tag: tag.into(), child, tail })
}

fn forward<R: AsyncRead + Unpin + Send + 'static>(
    r: R,
    tag: String,
    tail: Tail,
    tx: Option<mpsc::UnboundedSender<String>>,
    queries: Option<QuerySink>,
) {
    tokio::spawn(async move {
        let mut lines = BufReader::new(r).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            if let Some(q) = queries.as_ref().filter(|_| is_query_log(&line)) {
                let _ = q.tx.send((q.source.clone(), line));
                continue;
            }
            log::info!("[{tag}] {line}");
            {
                let mut t = tail.lock().expect("tail lock");
                if t.len() >= 20 {
                    t.pop_front();
                }
                t.push_back(line.clone());
            }
            if let Some(tx) = &tx {
                let _ = tx.send(line);
            }
        }
    });
}

/// Starts hostapd and waits until it reports AP-ENABLED.
/// Returns the running hostapd and a stream of its later output (for WPS events).
pub async fn hostapd(conf: &str, tag: &str) -> Result<(Managed, mpsc::UnboundedReceiver<String>)> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    let mut m = spawn("hostapd", &[conf], tag, Some(tx), None)?;
    let deadline = tokio::time::sleep(Duration::from_secs(15));
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            line = rx.recv() => match line {
                Some(l) if l.contains("AP-ENABLED") => return Ok((m, rx)),
                Some(l) if l.contains("AP-DISABLED") || l.contains("interface state") && l.contains("->DISABLED") => {
                    let out = m.last_output();
                    m.stop().await;
                    bail!("hostapd failed: {out}");
                }
                Some(_) => {}
                None => {
                    let _ = m.child.wait().await;
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    bail!("hostapd exited: {}", m.last_output());
                }
            },
            _ = &mut deadline => {
                let out = m.last_output();
                m.stop().await;
                return Err(anyhow!("hostapd did not enable the AP within 15s: {out}"));
            }
        }
    }
}

pub async fn dnsmasq(conf: &str, tag: &str, queries: Option<QuerySink>) -> Result<Managed> {
    let conf_arg = format!("--conf-file={conf}");
    let mut m = spawn("dnsmasq", &["--keep-in-foreground", "--log-facility=-", &conf_arg], tag, None, queries)?;
    tokio::time::sleep(Duration::from_millis(400)).await;
    if !m.alive() {
        tokio::time::sleep(Duration::from_millis(50)).await;
        bail!("dnsmasq exited: {}", m.last_output());
    }
    Ok(m)
}


/// One request on hostapd's control socket (like hostapd_cli, without needing it installed).
pub async fn hostapd_ctrl(ctrl_dir: &std::path::Path, iface: &str, cmd: &str) -> Result<String> {
    use std::sync::atomic::{AtomicU32, Ordering};
    static SEQ: AtomicU32 = AtomicU32::new(0);
    let local = ctrl_dir.with_file_name(format!("ctrl-{}-{}", std::process::id(), SEQ.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_file(&local);
    let sock = tokio::net::UnixDatagram::bind(&local).with_context(|| format!("binding {}", local.display()))?;
    let res = async {
        sock.connect(ctrl_dir.join(iface)).context("hostapd control socket")?;
        sock.send(cmd.as_bytes()).await?;
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(3), sock.recv(&mut buf))
            .await
            .map_err(|_| anyhow!("hostapd did not answer {cmd}"))??;
        let reply = String::from_utf8_lossy(&buf[..n]).trim().to_string();
        if reply.starts_with("FAIL") || reply.starts_with("UNKNOWN COMMAND") {
            bail!("hostapd refused {cmd}: {reply}");
        }
        Ok(reply)
    }
    .await;
    let _ = std::fs::remove_file(&local);
    res
}

#[cfg(test)]
mod tests {
    #[test]
    fn query_lines() {
        assert!(super::is_query_log("dnsmasq[147]: 3 10.77.0.23/56214 config ads.test is NXDOMAIN"));
        assert!(!super::is_query_log("dnsmasq-dhcp[147]: 1234 DHCPACK(apctl0) 10.77.0.23 aa:bb"));
        assert!(!super::is_query_log("dnsmasq[147]: started, version 2.91 cachesize 150"));
    }
}
