use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

use colored::Colorize;

use crate::cli::run_ssh_and_print;
use crate::error::{BmcError, Result};
use crate::ssh::SshManager;
use crate::state::SharedState;

pub const CRYPTO_COMMANDS: &[&str] = &[
    // TPM2 (62)
    "tpm2.getcap",
    "tpm2.startup",
    "tpm2.selftest",
    "tpm2.pcrread",
    "tpm2.getrandom",
    "tpm2.clear",
    "tpm2.createprimary",
    "tpm2.create",
    "tpm2.load",
    "tpm2.readpublic",
    "tpm2.readcontext",
    "tpm2.print",
    "tpm2.hash",
    "tpm2.sign",
    "tpm2.verifysignature",
    "tpm2.nvdefine",
    "tpm2.nvwrite",
    "tpm2.nvread",
    "tpm2.nvundefine",
    "tpm2.info",
    "tpm2.status",
    "tpm2.help",
    "tpm2.evictcontrol",
    "tpm2.readpublic.export",
    "tpm2.sign.advanced",
    "tpm2.verifysignature.advanced",
    "tpm2.nvdefine.advanced",
    "tpm2.nvwrite.file",
    "tpm2.nvread.tofile",
    "tpm2.loadexternal.cert",
    "tpm2.storecert.nv",
    "tpm2.migrate.nv2obj",
    "tpm2.cert.as.object",
    "tpm2.cert.unseal",
    "scmd",
    "tpm2.create.csr",
    "tpm2.create.selfsigned",
    "tpm2.sign.cert",
    "tpm2.verify",
    "tpm2.verify-verbose",
    "tpm2.verify-chain",
    "tpm2.show-chain",
    "tpm2.verify-server",
    "tpm2.verify-client",
    "tpm2.verify-at-time",
    "tpm2.verify-at-epoch",
    "tpm2.verify-server-cert",
    "tpm2.test-mtls",
    "tpm2.test-mtls-verify",
    "tpm2.test-mtls-sni",
    "tpm2.verify-mtls",
    "tpm2.verify-nv",
    "tpm2.verify-nv-verbose",
    "tpm2.verify-nv-chain",
    "tpm2.verify-nv-server",
    "tpm2.verify-nv-client",
    "tpm2.verify-nv-at-time",
    "tpm2.verify-nv-at-epoch",
    "tpm2.verify-nv-server-cert",
    "tpm2.show-nv-chain",
    "tpm2.test-nv-mtls",
    "tpm2.verifymtls",
    // OpenSSL (48)
    "ssl.verify",
    "ssl.verify-verbose",
    "ssl.verify-chain",
    "ssl.show-chain",
    "ssl.cert-info",
    "ssl.cert-dates",
    "ssl.cert-startdate",
    "ssl.cert-enddate",
    "ssl.cert-subject",
    "ssl.cert-issuer",
    "ssl.cert-serial",
    "ssl.cert-fingerprint",
    "ssl.check-expiry",
    "ssl.check-expiry-in",
    "ssl.verify-server",
    "ssl.verify-client",
    "ssl.verify-at-time",
    "ssl.verify-at-epoch",
    "ssl.gen-ca",
    "ssl.gen-csr",
    "ssl.sign-cert",
    "ssl.sign-cert-tpm",
    "ssl.extract-pubkey",
    "ssl.show-pubkey",
    "ssl.pem-to-der",
    "ssl.der-to-pem",
    "ssl.create-chain",
    "ssl.inspect-server",
    "ssl.get-server-cert",
    "ssl.save-server-cert",
    "ssl.check-server-expiry",
    "ssl.get-server-subject",
    "ssl.get-server-issuer",
    "ssl.get-server-fingerprint",
    "ssl.inspect-server-sni",
    "ssl.verify-server-cert",
    "ssl.get-server-chain",
    "ssl.test-connection",
    "ssl.test-tls-version",
    "ssl.test-mtls",
    "ssl.test-mtls-verify",
    "ssl.test-mtls-chain",
    "ssl.test-mtls-sni",
    "ssl.verify-mtls",
    "ssl.test-mtls-version",
    "ssl.debug-mtls",
    "ssl.custom",
    "ssl.test-workflow",
    // OpenSSL Local/Enhanced (8)
    "ssl.java-gen-keypair",
    "ssl.java-gen-ec-keypair",
    "ssl.java-gen-ca-with-key",
    "ssl.java-gen-entity-with-key",
    "ssl.java-workflow-ca",
    "ssl.java-workflow-entity",
    "ssl.java-list-curves",
    "ssl.java-key-info",
];

pub async fn dispatch(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    if cmd == "scmd" {
        if rest.is_empty() {
            return Err(BmcError::InvalidArgs("Usage: scmd <command...>".into()));
        }
        run_ssh_and_print(ssh, state, &rest.join(" ")).await?;
        return Ok(true);
    }

    if cmd.starts_with("tpm2.") {
        return dispatch_tpm2(cmd, rest, state, ssh).await;
    }

    if cmd.starts_with("ssl.java-") {
        return dispatch_ssl_local(cmd, rest).await;
    }

    if cmd.starts_with("ssl.") {
        return dispatch_ssl(cmd, rest, state, ssh).await;
    }

    Ok(false)
}

// ── TPM2 Dispatch ───────────────────────────────────────────────────────────

async fn dispatch_tpm2(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    match cmd {
        "tpm2.getcap" => {
            let p = parse_opts(rest, &["--capability", "-c"]);
            let cap = p.get("--capability").or(p.pos(0)).unwrap_or("properties-fixed");
            run_ssh_and_print(ssh, state, &format!("tpm2_getcap {}", cap)).await?;
        }
        "tpm2.startup" => {
            let clear = has_flag(rest, &["--clear", "-c"]);
            run_ssh_and_print(ssh, state, if clear { "tpm2_startup -c" } else { "tpm2_startup" })
                .await?;
        }
        "tpm2.selftest" => {
            let full = has_flag(rest, &["--fulltest", "-f"]);
            run_ssh_and_print(ssh, state, if full { "tpm2_selftest -f" } else { "tpm2_selftest" })
                .await?;
        }
        "tpm2.pcrread" => {
            let p = parse_opts(rest, &["--pcr", "-p"]);
            let c = match p.get("--pcr").or(p.pos(0)) {
                Some(idx) if !idx.is_empty() => format!("tpm2_pcrread sha256:{}", idx),
                _ => "tpm2_pcrread".into(),
            };
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "tpm2.getrandom" => {
            let p = parse_opts(rest, &["--bytes", "-b"]);
            let b = p.get("--bytes").or(p.pos(0)).unwrap_or("32");
            run_ssh_and_print(ssh, state, &format!("tpm2_getrandom --hex {}", b)).await?;
        }
        "tpm2.clear" => {
            println!("{}", "WARNING: TPM2 Clear - This will erase all TPM data!".red());
            run_ssh_and_print(ssh, state, "tpm2_clear").await?;
        }
        "tpm2.createprimary" => {
            let p = parse_opts(rest, &["--hierarchy", "-C", "--key-algorithm", "-G", "--context", "-c"]);
            let h = p.get("--hierarchy").unwrap_or("o");
            let alg = p.get("--key-algorithm").unwrap_or("rsa");
            let ctx = p.get("--context").unwrap_or("primary.ctx");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_createprimary -C {} -G {} -c {}", h, alg, ctx),
            )
            .await?;
        }
        "tpm2.create" => {
            let p = parse_opts(
                rest,
                &[
                    "--parent", "-C", "--key-algorithm", "-G", "--public", "-u", "--private", "-r",
                    "--attributes", "-a", "--auth", "-p",
                ],
            );
            let parent = p.get("--parent").unwrap_or("primary.ctx");
            let alg = p.get("--key-algorithm").unwrap_or("rsa2048");
            let pubf = p.get("--public").unwrap_or("key.pub");
            let privf = p.get("--private").unwrap_or("key.priv");
            let attrs = p.get("--attributes").unwrap_or("");
            let auth = p.get("--auth").unwrap_or("");
            let mut c = format!(
                "cd /tmp && tpm2_create -C {} -G {} -u {} -r {}",
                parent, alg, pubf, privf
            );
            if !attrs.is_empty() {
                c.push_str(&format!(" -a '{}'", attrs));
            }
            if !auth.is_empty() {
                c.push_str(&format!(" -p '{}'", auth));
            }
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "tpm2.load" => {
            let p = parse_opts(rest, &["--parent", "-C", "--public", "-u", "--private", "-r", "--context", "-c"]);
            let parent = p.get("--parent").unwrap_or("primary.ctx");
            let pubf = p.get("--public").unwrap_or("key.pub");
            let privf = p.get("--private").unwrap_or("key.priv");
            let ctx = p.get("--context").unwrap_or("key.ctx");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_load -C {} -u {} -r {} -c {}", parent, pubf, privf, ctx),
            )
            .await?;
        }
        "tpm2.readpublic" => {
            let p = parse_opts(rest, &["--context", "-c", "--format", "-f", "--output", "-o"]);
            let ctx = p.get("--context").or(p.pos(0)).unwrap_or("key.ctx");
            let fmt = p.get("--format").unwrap_or("pem");
            let out = p.get("--output").unwrap_or("");
            let mut c = format!("cd /tmp && tpm2_readpublic -c {} -f {}", ctx, fmt);
            if !out.is_empty() {
                c.push_str(&format!(" -o {}", out));
            }
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "tpm2.readcontext" => {
            let p = parse_opts(rest, &["--context", "-c", "--context-out", "--name-out", "-n"]);
            let ctx = req_opt(&p, "--context", 0, "tpm2.readcontext -c <handle>")?;
            let cout = p.get("--context-out").unwrap_or("key.ctx");
            let nout = p.get("--name-out").unwrap_or("");
            let mut c = format!("cd /tmp && tpm2_readpublic -c {} -o {}.pub", ctx, cout);
            if !nout.is_empty() {
                c.push_str(&format!(" -n {}", nout));
            }
            run_ssh_and_print(ssh, state, &c).await?;
        }
        "tpm2.print" => {
            let p = parse_opts(rest, &["--type", "-t", "--file", "-f", "--handle", "-c"]);
            if let Some(h) = p.get("--handle") {
                run_ssh_and_print(ssh, state, &format!("cd /tmp && tpm2_readpublic -c {}", h)).await?;
            } else {
                let t = p.get("--type").unwrap_or("TPMS_CONTEXT");
                let f = p.get("--file").unwrap_or("context.ctx");
                run_ssh_and_print(ssh, state, &format!("cd /tmp && tpm2_print -t {} {}", t, f)).await?;
            }
        }
        "tpm2.hash" => {
            let p = parse_opts(rest, &["--data", "-d", "--algorithm", "-g"]);
            let data = req_opt(&p, "--data", 0, "tpm2.hash --data <text>")?;
            let alg = p.get("--algorithm").unwrap_or("sha256");
            run_ssh_and_print(
                ssh,
                state,
                &format!("printf '%s' '{}' | tpm2_hash -C e -g {} --hex", data, alg),
            )
            .await?;
        }
        "tpm2.sign" => {
            let p = parse_opts(rest, &["--context", "-c", "--message", "-m", "--signature", "-o", "--algorithm", "-g"]);
            let ctx = p.get("--context").unwrap_or("key.ctx");
            let msg = req_opt(&p, "--message", 0, "tpm2.sign --context key.ctx --message msg.txt")?;
            let sig = p.get("--signature").unwrap_or("sig.bin");
            let alg = p.get("--algorithm").unwrap_or("sha256");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_sign -c {} -g {} -o {} {}", ctx, alg, sig, msg),
            )
            .await?;
        }
        "tpm2.verifysignature" => {
            let p = parse_opts(rest, &["--key", "-c", "--message", "-m", "--signature", "-s", "--algorithm", "-g"]);
            let key = p.get("--key").unwrap_or("key.ctx");
            let msg = req_opt(&p, "--message", 0, "tpm2.verifysignature --key key.ctx --message msg.txt")?;
            let sig = p.get("--signature").unwrap_or("sig.bin");
            let alg = p.get("--algorithm").unwrap_or("sha256");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_verifysignature -c {} -g {} -s {} -m {}", key, alg, sig, msg),
            )
            .await?;
        }
        "tpm2.nvdefine" => {
            let p = parse_opts(rest, &["--index", "-i", "--size", "-s", "--hierarchy", "-C"]);
            let idx = req_opt(&p, "--index", 0, "tpm2.nvdefine --index 0x1500001 --size 32")?;
            let size = p.get("--size").unwrap_or("32");
            let h = p.get("--hierarchy").unwrap_or("o");
            run_ssh_and_print(
                ssh,
                state,
                &format!("tpm2_nvdefine {} -C {} -s {}", idx, h, size),
            )
            .await?;
        }
        "tpm2.nvdefine.advanced" => {
            let p = parse_opts(rest, &["--index", "-i", "--size", "-s", "--attributes", "-a", "--hierarchy", "-C"]);
            let idx = req_opt(&p, "--index", 0, "tpm2.nvdefine.advanced --index <idx>")?;
            let size = p.get("--size").unwrap_or("2048");
            let attrs = p.get("--attributes").unwrap_or("ownerread|ownerwrite");
            let h = p.get("--hierarchy").unwrap_or("o");
            run_ssh_and_print(
                ssh,
                state,
                &format!("tpm2_nvdefine {} -C {} -s {} -a '{}'", idx, h, size, attrs),
            )
            .await?;
        }
        "tpm2.nvwrite" => {
            let p = parse_opts(rest, &["--index", "-i", "--data", "-d", "--hierarchy", "-C"]);
            let idx = req_opt(&p, "--index", 0, "tpm2.nvwrite --index <idx> --data <str>")?;
            let data = req_opt(&p, "--data", 1, "tpm2.nvwrite --index <idx> --data <str>")?;
            let h = p.get("--hierarchy").unwrap_or("o");
            run_ssh_and_print(
                ssh,
                state,
                &format!("printf '%s' '{}' | tpm2_nvwrite {} -C {} -i -", data, idx, h),
            )
            .await?;
        }
        "tpm2.nvwrite.file" => {
            let p = parse_opts(rest, &["--index", "-i", "--input", "-f", "--hierarchy", "-C"]);
            let idx = req_opt(&p, "--index", 0, "tpm2.nvwrite.file --index <idx> --input <file>")?;
            let input = req_opt(&p, "--input", 1, "tpm2.nvwrite.file --index <idx> --input <file>")?;
            let h = p.get("--hierarchy").unwrap_or("o");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_nvwrite {} -C {} -i {}", idx, h, input),
            )
            .await?;
        }
        "tpm2.nvread" => {
            let p = parse_opts(rest, &["--index", "-i", "--size", "-s", "--hierarchy", "-C"]);
            let idx = req_opt(&p, "--index", 0, "tpm2.nvread --index <idx>")?;
            let h = p.get("--hierarchy").unwrap_or("o");
            let size_arg = p.get("--size").map(|s| format!(" -s {}", s)).unwrap_or_default();
            run_ssh_and_print(
                ssh,
                state,
                &format!("tpm2_nvread {} -C {}{} --print-yaml 2>/dev/null || tpm2_nvread {} -C {}{} | hexdump -C", idx, h, size_arg, idx, h, size_arg),
            )
            .await?;
        }
        "tpm2.nvread.tofile" => {
            let p = parse_opts(rest, &["--index", "-i", "--output", "-o", "--size", "-s", "--hierarchy", "-C"]);
            let idx = req_opt(&p, "--index", 0, "tpm2.nvread.tofile --index <idx> --output <file>")?;
            let out = req_opt(&p, "--output", 1, "tpm2.nvread.tofile --index <idx> --output <file>")?;
            let h = p.get("--hierarchy").unwrap_or("o");
            let size_arg = p.get("--size").map(|s| format!(" -s {}", s)).unwrap_or_default();
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_nvread {} -C {}{} -o {}", idx, h, size_arg, out),
            )
            .await?;
        }
        "tpm2.nvundefine" => {
            let p = parse_opts(rest, &["--index", "-i", "--hierarchy", "-C"]);
            let idx = req_opt(&p, "--index", 0, "tpm2.nvundefine --index <idx>")?;
            let h = p.get("--hierarchy").unwrap_or("o");
            run_ssh_and_print(ssh, state, &format!("tpm2_nvundefine {} -C {}", idx, h)).await?;
        }
        "tpm2.info" => {
            run_ssh_and_print(
                ssh,
                state,
                "echo '=== TPM Properties ===' && tpm2_getcap properties-fixed && echo '=== Handles ===' && tpm2_getcap handles-persistent && tpm2_getcap handles-nv-index",
            )
            .await?;
        }
        "tpm2.status" => {
            run_ssh_and_print(
                ssh,
                state,
                "ls -la /dev/tpm* 2>/dev/null && tpm2_getcap properties-variable",
            )
            .await?;
        }
        "tpm2.help" => {
            println!("{}", "TPM2 Commands:".bold().cyan());
            println!("  Basic: tpm2.getcap / startup / selftest / pcrread / getrandom / clear / info / status");
            println!("  Keys:  tpm2.createprimary / create / load / readpublic / readpublic.export / readcontext / print / evictcontrol");
            println!("  Sign:  tpm2.hash / sign / sign.advanced / verifysignature / verifysignature.advanced");
            println!("  NV:    tpm2.nvdefine / nvdefine.advanced / nvwrite / nvwrite.file / nvread / nvread.tofile / nvundefine");
            println!("  Certs: tpm2.loadexternal.cert / storecert.nv / migrate.nv2obj / cert.as.object / cert.unseal");
            println!("         tpm2.create.csr / create.selfsigned / sign.cert");
            println!("  mTLS:  tpm2.verify* / verify-nv* / test-mtls* / test-nv-mtls / verifymtls");
        }
        "tpm2.evictcontrol" => {
            let p = parse_opts(rest, &["--context", "-c", "--handle", "-p", "--hierarchy", "-C"]);
            let ctx = req_opt(&p, "--context", 0, "tpm2.evictcontrol --context <ctx> --handle <hdl>")?;
            let hdl = req_opt(&p, "--handle", 1, "tpm2.evictcontrol --context <ctx> --handle <hdl>")?;
            let h = p.get("--hierarchy").unwrap_or("o");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_evictcontrol -C {} -c {} {}", h, ctx, hdl),
            )
            .await?;
        }
        "tpm2.readpublic.export" => {
            let p = parse_opts(rest, &["--handle", "-c", "--output", "-o"]);
            let hdl = req_opt(&p, "--handle", 0, "tpm2.readpublic.export --handle <hdl> --output <pem>")?;
            let out = p.get("--output").unwrap_or("public.pem");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_readpublic -c {} -f pem -o {}", hdl, out),
            )
            .await?;
        }
        "tpm2.sign.advanced" => {
            let p = parse_opts(rest, &["--handle", "-c", "--hash", "-m", "--signature", "-o", "--scheme", "-s", "--alg", "-g"]);
            let hdl = req_opt(&p, "--handle", 0, "tpm2.sign.advanced")?;
            let hash = req_opt(&p, "--hash", 1, "tpm2.sign.advanced")?;
            let sig = p.get("--signature").unwrap_or("test.sig");
            let alg = p.get("--alg").unwrap_or("sha256");
            let scheme = p.get("--scheme").unwrap_or("rsassa");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_sign -c {} -g {} -s {} -o {} -d {}", hdl, alg, scheme, sig, hash),
            )
            .await?;
        }
        "tpm2.verifysignature.advanced" => {
            let p = parse_opts(rest, &["--handle", "-c", "--hash", "-m", "--signature", "-s", "--alg", "-g"]);
            let hdl = req_opt(&p, "--handle", 0, "tpm2.verifysignature.advanced")?;
            let hash = req_opt(&p, "--hash", 1, "tpm2.verifysignature.advanced")?;
            let sig = p.get("--signature").unwrap_or("test.sig");
            let alg = p.get("--alg").unwrap_or("sha256");
            run_ssh_and_print(
                ssh,
                state,
                &format!("cd /tmp && tpm2_verifysignature -c {} -g {} -s {} -d {}", hdl, alg, sig, hash),
            )
            .await?;
        }
        "tpm2.loadexternal.cert" | "tpm2.storecert.nv" => {
            let p = parse_opts(rest, &["--cert", "-c", "--index", "-i", "--export-path", "-e"]);
            let cert = req_opt(&p, "--cert", 0, &format!("{} --cert <file> --index <idx>", cmd))?;
            let idx = p.get("--index").unwrap_or("0x1500001");
            let exp = p.get("--export-path").unwrap_or("/etc/ssl/certs/tpm-cert.pem");
            let script = if cmd == "tpm2.loadexternal.cert" {
                format!(
                    "sz=$(wc -c < /tmp/{cert}); tpm2_nvundefine {idx} -C o 2>/dev/null || true; tpm2_nvdefine {idx} -C o -s $sz -a 'ownerread|ownerwrite|authread' && tpm2_nvwrite {idx} -C o -i /tmp/{cert} && tpm2_nvread {idx} -C o -o {exp} && openssl x509 -in {exp} -text -noout | head -10"
                )
            } else {
                format!(
                    "sz=$(wc -c < /tmp/{cert}); tpm2_nvundefine {idx} -C o 2>/dev/null || true; tpm2_nvdefine {idx} -C o -s $sz -a 'ownerread|ownerwrite|authread' && tpm2_nvwrite {idx} -C o -i /tmp/{cert}"
                )
            };
            run_ssh_and_print(ssh, state, &script).await?;
        }
        "tpm2.migrate.nv2obj" => {
            let p = parse_opts(rest, &["--nv-index", "-n", "--handle", "-c"]);
            let nv = p.get("--nv-index").unwrap_or("0x1500001");
            let hdl = p.get("--handle").unwrap_or("0x81000001");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "cd /tmp && tpm2_nvread {nv} -C o -o /tmp/nv_mig.pem && tpm2_createprimary -C o -c /tmp/mig_prim.ctx && tpm2_create -C /tmp/mig_prim.ctx -G keyedhash -i /tmp/nv_mig.pem -u /tmp/mig.pub -r /tmp/mig.priv && tpm2_load -C /tmp/mig_prim.ctx -u /tmp/mig.pub -r /tmp/mig.priv -c /tmp/mig.ctx && tpm2_evictcontrol -C o -c /tmp/mig.ctx {hdl} && rm -f /tmp/nv_mig.pem /tmp/mig_prim.ctx /tmp/mig.pub /tmp/mig.priv /tmp/mig.ctx"
                ),
            )
            .await?;
        }
        "tpm2.cert.as.object" => {
            let p = parse_opts(rest, &["--cert", "-c", "--handle", "-H"]);
            let cert = req_opt(&p, "--cert", 0, "tpm2.cert.as.object --cert <file> --handle <hdl>")?;
            let hdl = p.get("--handle").unwrap_or("0x81000001");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "cd /tmp && tpm2_createprimary -C o -c /tmp/obj_prim.ctx && tpm2_create -C /tmp/obj_prim.ctx -G keyedhash -i /tmp/{cert} -u /tmp/obj.pub -r /tmp/obj.priv && tpm2_load -C /tmp/obj_prim.ctx -u /tmp/obj.pub -r /tmp/obj.priv -c /tmp/obj.ctx && tpm2_evictcontrol -C o -c /tmp/obj.ctx {hdl} && rm -f /tmp/obj_prim.ctx /tmp/obj.pub /tmp/obj.priv /tmp/obj.ctx"
                ),
            )
            .await?;
        }
        "tpm2.cert.unseal" => {
            let p = parse_opts(rest, &["--handle", "-c", "--output", "-o"]);
            let hdl = p.get("--handle").unwrap_or("0x81000001");
            let out = p.get("--output").unwrap_or("cert.pem");
            run_ssh_and_print(
                ssh,
                state,
                &format!("tpm2_unseal -c {} -o /tmp/{}", hdl, out),
            )
            .await?;
        }
        "tpm2.create.csr" => {
            let p = parse_opts(rest, &["--handle", "-c", "--subject", "-s", "--output", "-o", "--password", "-p"]);
            let hdl = p.get("--handle").unwrap_or("0x81010001");
            let subj = p.get("--subject").unwrap_or("/C=US/ST=California/L=SanJose/O=MyCompany/OU=BMC/CN=bmc.example.com");
            let out = p.get("--output").unwrap_or("device.csr");
            let pass = p.get("--password").unwrap_or("");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "openssl req -new -engine tpm2tss -keyform engine -key {} -out /tmp/{} -subj '{}' -passin pass:'{}' 2>&1",
                    hdl, out, subj, pass
                ),
            )
            .await?;
        }
        "tpm2.create.selfsigned" => {
            let p = parse_opts(rest, &["--handle", "-c", "--subject", "-s", "--output", "-o", "--days", "-d", "--password", "-p"]);
            let hdl = p.get("--handle").unwrap_or("0x81010001");
            let subj = p.get("--subject").unwrap_or("/C=US/O=MyOrg/CN=CA");
            let out = p.get("--output").unwrap_or("ca.crt");
            let days = p.get("--days").unwrap_or("3650");
            let pass = p.get("--password").unwrap_or("");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "openssl req -new -x509 -engine tpm2tss -keyform engine -key {} -out /tmp/{} -days {} -subj '{}' -passin pass:'{}' 2>&1",
                    hdl, out, days, subj, pass
                ),
            )
            .await?;
        }
        "tpm2.sign.cert" => {
            let p = parse_opts(rest, &["--ca-handle", "-c", "--ca-cert", "--csr", "--output", "-o", "--days", "-d", "--password", "-p"]);
            let hdl = p.get("--ca-handle").unwrap_or("0x81010001");
            let ca = req_opt(&p, "--ca-cert", 0, "tpm2.sign.cert")?;
            let csr = req_opt(&p, "--csr", 1, "tpm2.sign.cert")?;
            let out = p.get("--output").unwrap_or("device.crt");
            let days = p.get("--days").unwrap_or("365");
            let pass = p.get("--password").unwrap_or("");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "cd /tmp && openssl x509 -req -in {} -CA {} -CAkeyform engine -CAkey {} -engine tpm2tss -CAcreateserial -out {} -days {} -passin pass:'{}' 2>&1",
                    csr, ca, hdl, out, days, pass
                ),
            )
            .await?;
        }
        "tpm2.verify" | "tpm2.verify-verbose" | "tpm2.verify-server" | "tpm2.verify-client"
        | "tpm2.verify-at-time" | "tpm2.verify-at-epoch" | "tpm2.verify-chain" | "tpm2.show-chain" => {
            let p = parse_opts(rest, &["--cert", "-c", "--ca-nv-index", "-i", "--intermediate", "--timestamp", "-t"]);
            let cert = req_opt(&p, "--cert", 0, cmd)?;
            let nv = p.get("--ca-nv-index").unwrap_or("0x1500001");
            let tmp_ca = "/tmp/tpm2_ca_verify.pem";
            let verify_cmd = match cmd {
                "tpm2.verify-verbose" => format!("openssl verify -verbose -CAfile {} /tmp/{}", tmp_ca, cert),
                "tpm2.verify-server" => format!("openssl verify -purpose sslserver -CAfile {} /tmp/{}", tmp_ca, cert),
                "tpm2.verify-client" => format!("openssl verify -purpose sslclient -CAfile {} /tmp/{}", tmp_ca, cert),
                "tpm2.verify-at-time" => {
                    let ts = p.get("--timestamp").unwrap_or("0");
                    format!("openssl verify -attime {} -CAfile {} /tmp/{}", ts, tmp_ca, cert)
                }
                "tpm2.verify-at-epoch" => format!("openssl verify -attime 0 -CAfile {} /tmp/{}", tmp_ca, cert),
                "tpm2.verify-chain" => {
                    let inter = req_opt(&p, "--intermediate", 1, cmd)?;
                    format!("openssl verify -CAfile {} -untrusted /tmp/{} /tmp/{}", tmp_ca, inter, cert)
                }
                "tpm2.show-chain" => format!("openssl crl2pkcs7 -nocrl -certfile /tmp/{} | openssl pkcs7 -print_certs -noout", cert),
                _ => format!("openssl verify -CAfile {} /tmp/{}", tmp_ca, cert),
            };
            run_ssh_and_print(
                ssh,
                state,
                &format!("tpm2_nvread {} -C o -o {} && {}; rm -f {}", nv, tmp_ca, verify_cmd, tmp_ca),
            )
            .await?;
        }
        "tpm2.verify-server-cert" => {
            let p = parse_opts(rest, &["--host", "--port", "-p", "--ca-nv-index", "-i"]);
            let host = req_opt(&p, "--host", 0, "tpm2.verify-server-cert --host <host>")?;
            let port = p.get("--port").unwrap_or("443");
            let nv = p.get("--ca-nv-index").unwrap_or("0x1500001");
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "tpm2_nvread {nv} -C o -o /tmp/tpm2_srv_ca.pem && echo | openssl s_client -connect {host}:{port} -CAfile /tmp/tpm2_srv_ca.pem -verify_return_error 2>&1 | grep -E 'Verify|Protocol|Cipher'; rm -f /tmp/tpm2_srv_ca.pem"
                ),
            )
            .await?;
        }
        "tpm2.test-mtls" | "tpm2.test-mtls-verify" | "tpm2.test-mtls-sni" | "tpm2.verify-mtls" => {
            let p = parse_opts(rest, &["--host", "--port", "-p", "--cert", "-c", "--key-handle", "-k", "--ca-nv-index", "-i", "--servername", "-s"]);
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            let cert = req_opt(&p, "--cert", 1, cmd)?;
            let kh = p.get("--key-handle").unwrap_or("0x81010002");
            let sni = p.get("--servername").unwrap_or(host);
            if let Some(nv) = p.get("--ca-nv-index") {
                run_ssh_and_print(
                    ssh,
                    state,
                    &format!(
                        "tpm2_nvread {nv} -C o -o /tmp/tpm2_mtls_ca.pem && echo | openssl s_client -connect {host}:{port} -servername {sni} -cert /tmp/{cert} -provider tpm2 -provider default -key handle:{kh} -CAfile /tmp/tpm2_mtls_ca.pem -verify_return_error 2>&1 | grep -E 'Protocol|Cipher|Verify|CONNECTED|error'; rm -f /tmp/tpm2_mtls_ca.pem"
                    ),
                )
                .await?;
            } else {
                run_ssh_and_print(
                    ssh,
                    state,
                    &format!(
                        "echo | openssl s_client -connect {host}:{port} -servername {sni} -cert /tmp/{cert} -provider tpm2 -provider default -key handle:{kh} 2>&1 | grep -E 'Protocol|Cipher|Verify|CONNECTED|error'"
                    ),
                )
                .await?;
            }
        }
        "tpm2.verify-nv" | "tpm2.verify-nv-verbose" | "tpm2.verify-nv-chain" | "tpm2.verify-nv-server"
        | "tpm2.verify-nv-client" | "tpm2.verify-nv-at-time" | "tpm2.verify-nv-at-epoch" | "tpm2.show-nv-chain" => {
            let p = parse_opts(rest, &["--cert-nv-index", "--ca-nv-index", "--intermediate", "--timestamp", "-t"]);
            let cnv = p.get("--cert-nv-index").unwrap_or("0x1500001");
            let can = p.get("--ca-nv-index").unwrap_or("0x1500002");
            let extra = match cmd {
                "tpm2.verify-nv-verbose" => " -verbose".to_string(),
                "tpm2.verify-nv-server" => " -purpose sslserver".to_string(),
                "tpm2.verify-nv-client" => " -purpose sslclient".to_string(),
                "tpm2.verify-nv-at-time" => format!(" -attime {}", p.get("--timestamp").unwrap_or("0")),
                "tpm2.verify-nv-at-epoch" => " -attime 0".to_string(),
                "tpm2.verify-nv-chain" => format!(" -untrusted /tmp/{}", p.get("--intermediate").unwrap_or("intermediate.pem")),
                _ => String::new(),
            };
            run_ssh_and_print(
                ssh,
                state,
                &format!(
                    "tpm2_nvread {cnv} -C o -o /tmp/nv_cert.pem && tpm2_nvread {can} -C o -o /tmp/nv_ca.pem && openssl verify{extra} -CAfile /tmp/nv_ca.pem /tmp/nv_cert.pem; rm -f /tmp/nv_cert.pem /tmp/nv_ca.pem"
                ),
            )
            .await?;
        }
        "tpm2.verify-nv-server-cert" | "tpm2.test-nv-mtls" | "tpm2.verifymtls" => {
            let p = parse_opts(
                rest,
                &[
                    "--host", "--port", "-p", "--cert-nv-index", "--cert-handle", "--ca-nv-index",
                    "--ca-handle", "--key-handle", "--verbose", "-v",
                ],
            );
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            let cert_h = p.get("--cert-handle").or(p.get("--cert-nv-index")).unwrap_or("0x1500001");
            let ca_h = p.get("--ca-handle").or(p.get("--ca-nv-index")).unwrap_or("0x1500002");
            let key_h = p.get("--key-handle").unwrap_or("0x81010001");
            let stamp = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis();
            let tc = format!("/tmp/tpm2_cert_{}.pem", stamp);
            let tca = format!("/tmp/tpm2_ca_{}.pem", stamp);
            let verbose = has_flag(rest, &["--verbose", "-v"]);
            let cmd_str = if verbose {
                format!(
                    "tpm2_nvread {cert_h} -C o -o {tc} && tpm2_nvread {ca_h} -C o -o {tca} && openssl x509 -in {tc} -noout -subject -issuer -dates && openssl verify -CAfile {tca} {tc} && openssl s_client -connect {host}:{port} -servername {host} -cert {tc} -provider tpm2 -provider default -key handle:{key_h} -CAfile {tca} -verify_return_error -state </dev/null 2>&1; rm -f {tc} {tca}"
                )
            } else {
                format!(
                    "tpm2_nvread {cert_h} -C o -o {tc} && tpm2_nvread {ca_h} -C o -o {tca} && openssl s_client -connect {host}:{port} -servername {host} -cert {tc} -provider tpm2 -provider default -key handle:{key_h} -CAfile {tca} -verify_return_error </dev/null 2>&1 | grep -E 'Protocol|Cipher|Verif|verif|handshake|error|alert|depth|CONNECTED'; rm -f {tc} {tca}"
                )
            };
            run_ssh_and_print(ssh, state, &cmd_str).await?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

// ── Remote OpenSSL Dispatch ─────────────────────────────────────────────────

async fn dispatch_ssl(
    cmd: &str,
    rest: &[String],
    state: &SharedState,
    ssh: &SshManager,
) -> Result<bool> {
    let p = parse_opts(
        rest,
        &[
            "--cert", "-c", "--ca", "--ca-path", "--capath", "--intermediate", "-i", "--seconds",
            "-s", "--timestamp", "-t", "--key", "-k", "--subject", "--days", "-d", "--out", "-o",
            "--csr", "--handle", "--host", "-h", "--port", "-p", "--servername", "--version", "-v",
            "--chain", "--command", "--files",
        ],
    );
    let ca_args = build_ca_args(p.get("--ca"), p.get("--ca-path"));

    let shell_cmd = match cmd {
        "ssl.verify" => {
            let cert = req_opt(&p, "--cert", 0, "ssl.verify --cert <c> --ca <ca>")?;
            format!("openssl verify{} {}", ca_args, cert)
        }
        "ssl.verify-verbose" => {
            let cert = req_opt(&p, "--cert", 0, "ssl.verify-verbose --cert <c> --ca <ca>")?;
            format!("openssl verify -verbose{} {}", ca_args, cert)
        }
        "ssl.verify-chain" => {
            let cert = req_opt(&p, "--cert", 0, "ssl.verify-chain")?;
            let inter = req_opt(&p, "--intermediate", 1, "ssl.verify-chain")?;
            format!("openssl verify{} -untrusted {} {}", ca_args, inter, cert)
        }
        "ssl.show-chain" => {
            let cert = req_opt(&p, "--cert", 0, "ssl.show-chain --cert <c>")?;
            format!("openssl crl2pkcs7 -nocrl -certfile {} | openssl pkcs7 -print_certs -noout", cert)
        }
        "ssl.cert-info" => format!("openssl x509 -in {} -text -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.cert-dates" => format!("openssl x509 -in {} -dates -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.cert-startdate" => format!("openssl x509 -in {} -startdate -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.cert-enddate" => format!("openssl x509 -in {} -enddate -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.cert-subject" => format!("openssl x509 -in {} -subject -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.cert-issuer" => format!("openssl x509 -in {} -issuer -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.cert-serial" => format!("openssl x509 -in {} -serial -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.cert-fingerprint" => format!("openssl x509 -in {} -fingerprint -sha256 -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.check-expiry" => format!("openssl x509 -in {} -checkend 0 -noout && echo 'Valid' || echo 'Expired'", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.check-expiry-in" => {
            let cert = req_opt(&p, "--cert", 0, cmd)?;
            let secs = p.get("--seconds").unwrap_or("86400");
            format!("openssl x509 -in {} -checkend {} -noout && echo 'Valid' || echo 'Expiring soon'", cert, secs)
        }
        "ssl.verify-server" => format!("openssl verify -purpose sslserver{} {}", ca_args, req_opt(&p, "--cert", 0, cmd)?),
        "ssl.verify-client" => format!("openssl verify -purpose sslclient{} {}", ca_args, req_opt(&p, "--cert", 0, cmd)?),
        "ssl.verify-at-time" => {
            let cert = req_opt(&p, "--cert", 0, cmd)?;
            let ts = p.get("--timestamp").unwrap_or("0");
            format!("openssl verify -attime {}{} {}", ts, ca_args, cert)
        }
        "ssl.verify-at-epoch" => format!("openssl verify -attime 0{} {}", ca_args, req_opt(&p, "--cert", 0, cmd)?),
        "ssl.gen-ca" => {
            let key = p.get("--key").unwrap_or("ca.key");
            let out = p.get("--out").unwrap_or("ca.crt");
            let subj = p.get("--subject").unwrap_or("/CN=TestCA");
            let days = p.get("--days").unwrap_or("3650");
            format!("openssl req -x509 -new -nodes -newkey rsa:2048 -keyout {} -out {} -days {} -subj '{}'", key, out, days, subj)
        }
        "ssl.gen-csr" => {
            let key = p.get("--key").unwrap_or("server.key");
            let out = p.get("--out").unwrap_or("server.csr");
            let subj = p.get("--subject").unwrap_or("/CN=bmc.local");
            format!("openssl req -new -nodes -newkey rsa:2048 -keyout {} -out {} -subj '{}'", key, out, subj)
        }
        "ssl.sign-cert" => {
            let csr = req_opt(&p, "--csr", 0, cmd)?;
            let ca = req_opt(&p, "--ca", 1, cmd)?;
            let key = req_opt(&p, "--key", 2, cmd)?;
            let out = p.get("--out").unwrap_or("signed.crt");
            let days = p.get("--days").unwrap_or("365");
            format!("openssl x509 -req -in {} -CA {} -CAkey {} -CAcreateserial -out {} -days {}", csr, ca, key, out, days)
        }
        "ssl.sign-cert-tpm" => {
            let csr = req_opt(&p, "--csr", 0, cmd)?;
            let ca = req_opt(&p, "--ca", 1, cmd)?;
            let hdl = p.get("--handle").unwrap_or("0x81010001");
            let out = p.get("--out").unwrap_or("signed.crt");
            let days = p.get("--days").unwrap_or("365");
            format!("openssl x509 -req -in {} -CA {} -CAkeyform engine -CAkey {} -engine tpm2tss -CAcreateserial -out {} -days {}", csr, ca, hdl, out, days)
        }
        "ssl.extract-pubkey" => {
            let cert = req_opt(&p, "--cert", 0, cmd)?;
            let out = p.get("--out").unwrap_or("pubkey.pem");
            format!("openssl x509 -in {} -pubkey -noout > {}", cert, out)
        }
        "ssl.show-pubkey" => format!("openssl x509 -in {} -pubkey -noout", req_opt(&p, "--cert", 0, cmd)?),
        "ssl.pem-to-der" => {
            let cert = req_opt(&p, "--cert", 0, cmd)?;
            let out = p.get("--out").unwrap_or("cert.der");
            format!("openssl x509 -in {} -outform der -out {}", cert, out)
        }
        "ssl.der-to-pem" => {
            let cert = req_opt(&p, "--cert", 0, cmd)?;
            let out = p.get("--out").unwrap_or("cert.pem");
            format!("openssl x509 -inform der -in {} -outform pem -out {}", cert, out)
        }
        "ssl.create-chain" => {
            let files = p.get("--files").or(p.pos(0)).ok_or_else(|| BmcError::InvalidArgs("Missing --files".into()))?;
            let out = p.get("--out").unwrap_or("chain.pem");
            format!("cat {} > {}", files.replace(',', " "), out)
        }
        "ssl.inspect-server" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} 2>/dev/null | openssl x509 -text -noout", host, port)
        }
        "ssl.get-server-cert" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} 2>/dev/null | openssl x509 -outform pem", host, port)
        }
        "ssl.save-server-cert" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            let out = p.get("--out").unwrap_or("server.pem");
            format!("echo | openssl s_client -connect {}:{} 2>/dev/null | openssl x509 -outform pem > {}", host, port, out)
        }
        "ssl.check-server-expiry" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} 2>/dev/null | openssl x509 -dates -noout", host, port)
        }
        "ssl.get-server-subject" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} 2>/dev/null | openssl x509 -subject -noout", host, port)
        }
        "ssl.get-server-issuer" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} 2>/dev/null | openssl x509 -issuer -noout", host, port)
        }
        "ssl.get-server-fingerprint" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} 2>/dev/null | openssl x509 -fingerprint -sha256 -noout", host, port)
        }
        "ssl.inspect-server-sni" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            let sni = p.get("--servername").unwrap_or(host);
            format!("echo | openssl s_client -connect {}:{} -servername {} 2>/dev/null | openssl x509 -text -noout", host, port, sni)
        }
        "ssl.verify-server-cert" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} {} -verify_return_error 2>&1 | grep -E 'Verify|Protocol|Cipher'", host, port, ca_args.replace("--ca", "-CAfile"))
        }
        "ssl.get-server-chain" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} -showcerts 2>/dev/null", host, port)
        }
        "ssl.test-connection" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            format!("echo | openssl s_client -connect {}:{} 2>&1 | grep -E 'CONNECTED|Protocol|Cipher|Verify'", host, port)
        }
        "ssl.test-tls-version" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            let ver = p.get("--version").unwrap_or("tls1_2");
            format!("echo | openssl s_client -connect {}:{} -{} 2>&1 | grep -E 'CONNECTED|Protocol|Cipher|error'", host, port, ver)
        }
        "ssl.test-mtls" | "ssl.test-mtls-verify" | "ssl.test-mtls-chain" | "ssl.test-mtls-sni"
        | "ssl.verify-mtls" | "ssl.test-mtls-version" | "ssl.debug-mtls" => {
            let host = req_opt(&p, "--host", 0, cmd)?;
            let port = p.get("--port").unwrap_or("443");
            let cert = req_opt(&p, "--cert", 1, cmd)?;
            let key = req_opt(&p, "--key", 2, cmd)?;
            let sni = p.get("--servername").unwrap_or(host);
            let ver_flag = if cmd == "ssl.test-mtls-version" {
                format!(" -{}", p.get("--version").unwrap_or("tls1_2"))
            } else {
                String::new()
            };
            let dbg = if cmd == "ssl.debug-mtls" { " -state -tlsextdebug" } else { "" };
            format!(
                "echo | openssl s_client -connect {}:{} -servername {} -cert {} -key {}{}{}{} 2>&1",
                host, port, sni, cert, key, ca_args, ver_flag, dbg
            )
        }
        "ssl.custom" => {
            let c = p.get("--command").map(str::to_string).unwrap_or_else(|| rest.join(" "));
            format!("openssl {}", c)
        }
        "ssl.test-workflow" => {
            "mkdir -p /tmp/ssl_wf && cd /tmp/ssl_wf && openssl req -x509 -new -nodes -newkey rsa:2048 -keyout ca.key -out ca.crt -days 365 -subj '/CN=TestCA' && openssl req -new -nodes -newkey rsa:2048 -keyout leaf.key -out leaf.csr -subj '/CN=leaf.local' && openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out leaf.crt -days 365 && openssl verify -CAfile ca.crt leaf.crt".to_string()
        }
        _ => return Ok(false),
    };

    run_ssh_and_print(ssh, state, &shell_cmd).await?;
    Ok(true)
}

// ── Local OpenSSL Dispatch (replaces OpenSslCommandsEnhanced) ───────────────

async fn dispatch_ssl_local(cmd: &str, rest: &[String]) -> Result<bool> {
    let p = parse_opts(
        rest,
        &[
            "--bits", "-b", "--curve", "-c", "--out", "-o", "--key", "-k", "--ca-key", "--ca-cert",
            "--subject", "-s", "--days", "-d", "--prefix",
        ],
    );
    match cmd {
        "ssl.java-gen-keypair" => {
            let bits = p.get("--bits").unwrap_or("2048");
            let out = p.get("--out").unwrap_or("rsa_key.pem");
            run_local_openssl(&["genrsa", "-out", out, bits]).await?;
        }
        "ssl.java-gen-ec-keypair" => {
            let curve = p.get("--curve").unwrap_or("prime256v1");
            let out = p.get("--out").unwrap_or("ec_key.pem");
            run_local_openssl(&["ecparam", "-name", curve, "-genkey", "-noout", "-out", out]).await?;
        }
        "ssl.java-gen-ca-with-key" => {
            let key = req_opt(&p, "--key", 0, cmd)?;
            let out = p.get("--out").unwrap_or("ca.crt");
            let subj = p.get("--subject").unwrap_or("/CN=TestCA");
            let days = p.get("--days").unwrap_or("3650");
            run_local_openssl(&["req", "-x509", "-new", "-key", key, "-out", out, "-days", days, "-subj", subj]).await?;
        }
        "ssl.java-gen-entity-with-key" => {
            let key = req_opt(&p, "--key", 0, cmd)?;
            let ca_cert = req_opt(&p, "--ca-cert", 1, cmd)?;
            let ca_key = req_opt(&p, "--ca-key", 2, cmd)?;
            let out = p.get("--out").unwrap_or("entity.crt");
            let subj = p.get("--subject").unwrap_or("/CN=entity.local");
            let days = p.get("--days").unwrap_or("365");
            let csr = format!("{}.csr", out);
            run_local_openssl(&["req", "-new", "-key", key, "-out", &csr, "-subj", subj]).await?;
            run_local_openssl(&["x509", "-req", "-in", &csr, "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial", "-out", out, "-days", days]).await?;
            let _ = tokio::fs::remove_file(&csr).await;
        }
        "ssl.java-workflow-ca" => {
            let prefix = p.get("--prefix").unwrap_or("ca");
            let key = format!("{}.key", prefix);
            let crt = format!("{}.crt", prefix);
            run_local_openssl(&["req", "-x509", "-new", "-nodes", "-newkey", "rsa:2048", "-keyout", &key, "-out", &crt, "-days", "3650", "-subj", "/CN=RootCA"]).await?;
        }
        "ssl.java-workflow-entity" => {
            let prefix = p.get("--prefix").unwrap_or("entity");
            let ca_cert = p.get("--ca-cert").unwrap_or("ca.crt");
            let ca_key = p.get("--ca-key").unwrap_or("ca.key");
            let key = format!("{}.key", prefix);
            let csr = format!("{}.csr", prefix);
            let crt = format!("{}.crt", prefix);
            run_local_openssl(&["req", "-new", "-nodes", "-newkey", "rsa:2048", "-keyout", &key, "-out", &csr, "-subj", "/CN=entity.local"]).await?;
            run_local_openssl(&["x509", "-req", "-in", &csr, "-CA", ca_cert, "-CAkey", ca_key, "-CAcreateserial", "-out", &crt, "-days", "365"]).await?;
            let _ = tokio::fs::remove_file(&csr).await;
        }
        "ssl.java-list-curves" => {
            run_local_openssl(&["ecparam", "-list_curves"]).await?;
        }
        "ssl.java-key-info" => {
            let key = req_opt(&p, "--key", 0, cmd)?;
            run_local_openssl(&["pkey", "-in", key, "-text", "-noout"]).await?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

async fn run_local_openssl(args: &[&str]) -> Result<()> {
    let out = tokio::process::Command::new("openssl")
        .args(args)
        .output()
        .await?;
    if !out.stdout.is_empty() {
        print!("{}", String::from_utf8_lossy(&out.stdout));
    }
    if !out.stderr.is_empty() {
        eprint!("{}", String::from_utf8_lossy(&out.stderr));
    }
    if !out.status.success() {
        return Err(BmcError::InvalidArgs(format!(
            "openssl exited with status {}",
            out.status
        )));
    }
    Ok(())
}

fn build_ca_args(ca_file: Option<&str>, ca_path: Option<&str>) -> String {
    let mut s = String::new();
    if let Some(f) = ca_file.filter(|x| !x.is_empty()) {
        s.push_str(&format!(" -CAfile {}", f));
    }
    if let Some(d) = ca_path.filter(|x| !x.is_empty()) {
        s.push_str(&format!(" -CApath {}", d));
    }
    s
}

struct Parsed {
    vals: HashMap<String, String>,
    pos: Vec<String>,
}

impl Parsed {
    fn get(&self, key: &str) -> Option<&str> {
        self.vals.get(key).map(String::as_str)
    }

    fn pos(&self, idx: usize) -> Option<&str> {
        self.pos.get(idx).map(String::as_str)
    }
}

fn parse_opts(args: &[String], val_pairs: &[&str]) -> Parsed {
    let mut vals = HashMap::new();
    let mut pos = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if let Some(canonical) = match_pair(a, val_pairs) {
            if i + 1 < args.len() {
                vals.insert(canonical.to_string(), args[i + 1].clone());
                i += 2;
                continue;
            }
        }
        pos.push(a.clone());
        i += 1;
    }
    Parsed { vals, pos }
}

fn match_pair<'a>(arg: &str, pairs: &'a [&'a str]) -> Option<&'a str> {
    let mut current_long: Option<&str> = None;
    for &item in pairs {
        if item.starts_with("--") {
            current_long = Some(item);
        }
        if item == arg {
            return current_long.or(Some(item));
        }
    }
    None
}

fn has_flag(args: &[String], flags: &[&str]) -> bool {
    args.iter().any(|a| flags.contains(&a.as_str()))
}

fn req_opt<'a>(p: &'a Parsed, key: &str, pos_idx: usize, usage: &str) -> Result<&'a str> {
    p.get(key)
        .or(p.pos(pos_idx))
        .ok_or_else(|| BmcError::InvalidArgs(format!("Usage: {}", usage)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_args_formats_file_and_path() {
        assert_eq!(build_ca_args(Some("ca.pem"), None), " -CAfile ca.pem");
        assert_eq!(build_ca_args(None, Some("/etc/ssl/certs")), " -CApath /etc/ssl/certs");
        assert_eq!(
            build_ca_args(Some("ca.pem"), Some("/etc/ssl/certs")),
            " -CAfile ca.pem -CApath /etc/ssl/certs"
        );
    }
}
