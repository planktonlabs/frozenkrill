#[cfg(feature = "cli_tests")]
use std::{
    fs,
    process::Command,
    str::FromStr,
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "cli_tests")]
use frozenkrill_core::{
    anyhow::{self, Context},
    bitcoin::{
        Amount, Psbt, TapSighashType, Transaction, TxIn, TxOut,
        absolute::LockTime,
        bip32::{ChildNumber, Xpub},
        secp256k1::Secp256k1,
        transaction,
    },
    log,
    miniscript::{Descriptor, DescriptorPublicKey, psbt::PsbtExt},
    output_descriptor::OutputDescriptor,
    psbt::{SigningPsbt, open_psbt_file, save_psbt_file},
    serde_json,
    utils::create_file,
    wallet_export::{MultisigJsonWalletPublicExportV0, SinglesigJsonWalletPublicExportV0},
};

#[cfg(feature = "cli_tests")]
use expectrl::{Eof, Regex, Session};

#[cfg(feature = "cli_tests")]
fn run_cli(args: &[&str]) -> anyhow::Result<Session> {
    run_cli_in(None, args)
}

#[cfg(feature = "cli_tests")]
fn run_cli_in(dir: Option<&std::path::Path>, args: &[&str]) -> anyhow::Result<Session> {
    // Sessions start with echo off. Turn it on so send_password can see a prompt disable it.
    let mut command = Command::new("sh");
    command
        .args(["-c", "stty echo && exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_frozenkrill"))
        .args(args);
    if let Some(dir) = dir {
        command.current_dir(dir);
    }
    log::info!("Running with args: {args:?}");
    let mut session = Session::spawn(command)?;
    session.set_expect_timeout(Some(Duration::from_secs(600)));
    Ok(session)
}

#[cfg(feature = "cli_tests")]
fn dialoguer_up_enter(p: &mut Session) -> anyhow::Result<()> {
    send_line(p, "k")?;
    Ok(())
}

#[cfg(feature = "cli_tests")]
fn send(p: &mut Session, s: &str) -> anyhow::Result<()> {
    p.send(s)?;
    Ok(())
}

#[cfg(feature = "cli_tests")]
fn send_line(p: &mut Session, s: &str) -> anyhow::Result<()> {
    p.send_line(s)?;
    Ok(())
}

// A password prompt is printed before the terminal stops echoing, and that switch discards any
// input already sent. Wait for it, otherwise the password can be lost and the test hangs.
#[cfg(feature = "cli_tests")]
fn send_password(p: &mut Session, password: &str) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(60);
    while p.get_process().get_echo()? {
        anyhow::ensure!(
            Instant::now() < deadline,
            "password prompt didn't disable echo"
        );
        thread::sleep(Duration::from_millis(5));
    }
    send_line(p, password)
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_generate_open_singlesig() -> anyhow::Result<()> {
    use pretty_assertions::{assert_eq, assert_ne};

    for wallet_type in ["standard", "compact"] {
        let temp = tempfile::tempdir()?;
        let keyfile1 = temp.path().join("keyfile1");
        create_file("keyfile1".as_bytes(), &keyfile1)?;
        let wallet_path = temp.path().join("mywallet");
        let public_info_path = temp.path().join("public_info.json");
        let nonduress_public_info_path = temp.path().join("public_info_non_duress.json");
        let mypassword = "Super11Ultra&SAASD*()";
        let mynonduresspassword = "seedpass";

        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "singlesig-generate",
            "--difficulty",
            "easy",
            "--enable-duress-wallet",
            "--wallet-file-type",
            wallet_type,
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            wallet_path.display().to_string().as_str(),
            public_info_path.display().to_string().as_str(),
        ])?;
        s.expect("Password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Enter a non duress seed password")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Wallet saved to")?;
        s.expect("Enter the non duress seed password again")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Exported public info to")?;
        s.expect("Exported non duress public info to")?;
        s.expect("Finished successfully!")?;
        s.expect(Eof)?;
        assert!(wallet_path.exists());
        assert!(public_info_path.exists());
        // It reveals the hidden wallet
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&nonduress_public_info_path)?.permissions();
            assert_eq!(mode.mode() & 0o777, 0o600);
        }
        let info = SinglesigJsonWalletPublicExportV0::from_path(&public_info_path)?;
        let non_duress_info =
            SinglesigJsonWalletPublicExportV0::from_path(&nonduress_public_info_path)?;
        assert_ne!(
            info.to_string_pretty()?,
            non_duress_info.to_string_pretty()?
        );
        let public_info_path2 = temp.path().join("public_info2.json");
        let nonduress_public_info_path2 = temp.path().join("public_info_non_duress2.json");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "singlesig-open",
            "--difficulty",
            "easy",
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            "--enable-duress-wallet",
            wallet_path.display().to_string().as_str(),
            "export-public-info",
            public_info_path2.display().to_string().as_str(),
            nonduress_public_info_path2.display().to_string().as_str(),
        ])?;
        s.expect("Password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Enter a non duress seed password")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Enter the non duress seed password again")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect(Eof)?;
        assert!(public_info_path2.exists());
        assert!(nonduress_public_info_path2.exists());
        let info2 = SinglesigJsonWalletPublicExportV0::from_path(&public_info_path2)?;
        let non_duress_info2 =
            SinglesigJsonWalletPublicExportV0::from_path(&nonduress_public_info_path2)?;
        assert_eq!(info.to_string_pretty()?, info2.to_string_pretty()?);
        assert_eq!(
            non_duress_info.to_string_pretty()?,
            non_duress_info2.to_string_pretty()?
        );
        eprintln!("generated and verified {wallet_type} singlesig wallet");

        eprintln!("opening generated wallet to change the password");
        let wallet_reencoded_path = temp.path().join("mywallet_reencoded");
        let mypassword_reencoded = "Super11Ultra&SAASD*()reencoded";
        let public_info_path_reencoded = temp.path().join("public_info_reencoded.json");
        let non_duress_path_reencoded = temp.path().join("non_duress_reencoded.json");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "singlesig-open",
            "--enable-duress-wallet",
            "--difficulty",
            "easy",
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            wallet_path.display().to_string().as_str(),
            "reencode",
            "--difficulty",
            "easy",
            "--wallet-file-type",
            "compact",
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            wallet_reencoded_path.display().to_string().as_str(),
        ])?;

        s.expect("Password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Enter a non duress seed password")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mynonduresspassword)?;

        s.expect("Enter a new password to encrypt the wallet")?;
        s.expect("Password:")?;
        send_password(&mut s, mypassword_reencoded)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword_reencoded)?;
        // Nothing tells that there is a non duress password
        let saved = s.expect("Wallet saved to")?;
        let end = s.expect(Eof)?;
        let log = [saved.before(), end.before()].concat();
        assert!(!String::from_utf8_lossy(&log).contains("duress"));
        assert!(wallet_reencoded_path.exists());

        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "singlesig-open",
            "--enable-duress-wallet",
            "--difficulty",
            "easy",
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            wallet_reencoded_path.display().to_string().as_str(),
            "export-public-info",
            public_info_path_reencoded.display().to_string().as_str(),
            non_duress_path_reencoded.display().to_string().as_str(),
        ])?;
        s.expect("Password:")?;
        send_password(&mut s, mypassword_reencoded)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword_reencoded)?;
        s.expect("Enter a non duress seed password")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Enter the non duress seed password again")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect(Eof)?;
        assert!(public_info_path_reencoded.exists());
        let public_info_reencoded =
            SinglesigJsonWalletPublicExportV0::from_path(&public_info_path_reencoded)?;
        assert_eq!(
            public_info_reencoded.to_string_pretty()?,
            info2.to_string_pretty()?
        );
        let non_duress_reencoded =
            SinglesigJsonWalletPublicExportV0::from_path(&non_duress_path_reencoded)?;
        assert_eq!(
            non_duress_reencoded.to_string_pretty()?,
            non_duress_info2.to_string_pretty()?
        );
    }
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_batch_generate_open_multisig() -> anyhow::Result<()> {
    use pretty_assertions::assert_eq;

    for wallet_type in ["standard", "compact"] {
        let temp = tempfile::tempdir()?;
        let wallet_path_prefix = temp.path().join("mywallet");
        let mypassword = "Super11Ultra&SAASD*()";
        let mynonduresspassword = "seedpass";

        println!("---> Will generate a batch of {wallet_type} singlesig wallets");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "singlesig-batch-generate-export",
            "--difficulty",
            "easy",
            "--enable-duress-wallet",
            "--wallet-file-type",
            wallet_type,
            "--wallets-quantity",
            "3",
            wallet_path_prefix.display().to_string().as_str(),
        ])?;
        s.expect("Do you want to pick one or more keyfiles?")?;
        send(&mut s, "n")?;
        s.expect("Continue without a keyfile?")?;
        send(&mut s, "y")?;
        s.expect("Password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Enter a non duress seed password")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect("Enter the non duress seed password again")?;
        send_password(&mut s, mynonduresspassword)?;
        s.expect(Eof)?;
        let wallets = fs::read_dir(temp.path())?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|i| {
                i.file_name().to_string_lossy().starts_with("mywallet")
                    && !i.file_name().to_string_lossy().ends_with(".json")
            })
            .map(|i| i.path())
            .collect::<Vec<_>>();
        assert_eq!(wallets.len(), 3);
        let multisig_path = temp.path().join("multisigwallet");
        let multisig_pub_path = temp.path().join("multisigwalletpub.json");
        let keyfile1 = temp.path().join("keyfile1");
        create_file("keyfile1".as_bytes(), &keyfile1)?;
        println!("---> Will generate a multisig wallet");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "multisig-generate",
            "--difficulty",
            "easy",
            "--wallet-file-type",
            wallet_type,
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            "--encrypted-wallet-output-file",
            multisig_path.display().to_string().as_str(),
            "2-of-3",
            wallets[0].display().to_string().as_str(),
            wallets[1].display().to_string().as_str(),
            wallets[2].display().to_string().as_str(),
            "--json-output-file",
            multisig_pub_path.display().to_string().as_str(),
        ])?;
        // try once with wrong password
        println!("---> Trying with wrong password on first wallet");
        s.expect("Have you used a keyfile when generating this wallet?")?;
        send(&mut s, "n")?;
        s.expect("Select one (leave the default if unsure)")?;
        dialoguer_up_enter(&mut s)?;
        s.expect("Password:")?;
        let wrongpassword = "wrongpassword";
        send_password(&mut s, wrongpassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, wrongpassword)?;
        s.expect("Enable duress feature for this wallet?")?;
        send(&mut s, "n")?;
        s.expect("Got an error, try to open this file again?")?;
        send(&mut s, "y")?;
        for i in 0..3 {
            println!("---> Opening singlesig wallet {i} for multisig generation");
            s.expect("Have you used a keyfile when generating this wallet?")?;
            send(&mut s, "n")?;
            s.expect("Select one (leave the default if unsure)")?;
            dialoguer_up_enter(&mut s)?;
            s.expect("Password:")?;
            send_password(&mut s, mypassword)?;
            s.expect("Confirm password:")?;
            send_password(&mut s, mypassword)?;
            s.expect("Enable duress feature for this wallet?")?;
            send(&mut s, "y")?;
            s.expect("Enter a non duress seed password")?;
            send_password(&mut s, mynonduresspassword)?;
            s.expect("Confirm password:")?;
            send_password(&mut s, mynonduresspassword)?;
        }
        let multisigpassword = "Super11Ultra!!!X";
        s.expect("Password:")?;
        send_password(&mut s, multisigpassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, multisigpassword)?;
        s.expect(Eof)?;
        assert!(multisig_path.exists());
        assert!(multisig_pub_path.exists());
        let info = MultisigJsonWalletPublicExportV0::from_path(&multisig_pub_path)?;
        let multisig_pub_path2 = temp.path().join("multisigwalletpub2.json");
        println!("---> Opening encrypted {wallet_type} multisig wallet");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "multisig-open",
            "--difficulty",
            "easy",
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            multisig_path.display().to_string().as_str(),
            "-i",
            wallets[0].display().to_string().as_str(),
            "-i",
            wallets[1].display().to_string().as_str(),
            "-i",
            wallets[2].display().to_string().as_str(),
            "export-public-info",
            multisig_pub_path2.display().to_string().as_str(),
        ])?;
        for i in 0..3 {
            println!("---> Opening signer wallet {i} for multisig operation");
            s.expect("Have you used a keyfile when generating this wallet?")?;
            send(&mut s, "n")?;
            s.expect("Select one (leave the default if unsure)")?;
            dialoguer_up_enter(&mut s)?;
            s.expect("Password:")?;
            send_password(&mut s, mypassword)?;
            s.expect("Confirm password:")?;
            send_password(&mut s, mypassword)?;
            s.expect("Enable duress feature for this wallet?")?;
            send(&mut s, "y")?;
            s.expect("Enter a non duress seed password")?;
            send_password(&mut s, mynonduresspassword)?;
            s.expect("Confirm password:")?;
            send_password(&mut s, mynonduresspassword)?;
        }
        s.expect("Password:")?;
        send_password(&mut s, multisigpassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, multisigpassword)?;
        s.expect(Eof)?;
        assert!(multisig_pub_path2.exists());
        let multisig_pub_path3 = temp.path().join("multisigwalletpub3.json");
        println!("---> Opening pub json multisig wallet");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "multisig-open",
            "--public-info",
            multisig_pub_path.display().to_string().as_str(),
            "-i",
            wallets[0].display().to_string().as_str(),
            "-i",
            wallets[1].display().to_string().as_str(),
            "-i",
            wallets[2].display().to_string().as_str(),
            "export-public-info",
            multisig_pub_path3.display().to_string().as_str(),
        ])?;
        for i in 0..3 {
            println!("---> Opening signer wallet {i} for multisig operation");
            s.expect("Have you used a keyfile when generating this wallet?")?;
            send(&mut s, "n")?;
            s.expect("Select one (leave the default if unsure)")?;
            dialoguer_up_enter(&mut s)?;
            s.expect("Password:")?;
            send_password(&mut s, mypassword)?;
            s.expect("Confirm password:")?;
            send_password(&mut s, mypassword)?;
            s.expect("Enable duress feature for this wallet?")?;
            send(&mut s, "y")?;
            s.expect("Enter a non duress seed password")?;
            send_password(&mut s, mynonduresspassword)?;
            s.expect("Confirm password:")?;
            send_password(&mut s, mynonduresspassword)?;
        }
        s.expect(Eof)?;
        assert!(multisig_pub_path3.exists());
        let info3 = MultisigJsonWalletPublicExportV0::from_path(&multisig_pub_path3)?;
        assert_eq!(info.to_string_pretty()?, info3.to_string_pretty()?);
        eprintln!("generated and verified {wallet_type} multisig wallet");

        let multisig_path_reencoded = temp.path().join("multisigwallet_reencoded");
        let multisigpassword_reencoded = "Super11Ultra!!!X(reencoded)";
        println!("---> Will reencode the multisig wallet with a different password and no keyfile");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "multisig-open",
            "--difficulty",
            "easy",
            "--keyfile",
            keyfile1.display().to_string().as_str(),
            multisig_path.display().to_string().as_str(),
            "reencode",
            "--wallet-file-type",
            wallet_type,
            "--difficulty",
            "easy",
            multisig_path_reencoded.display().to_string().as_str(),
        ])?;

        s.expect("Password:")?;
        send_password(&mut s, multisigpassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, multisigpassword)?;

        s.expect("Enter a new password to encrypt the wallet")?;
        s.expect("Password:")?;
        send_password(&mut s, multisigpassword_reencoded)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, multisigpassword_reencoded)?;
        s.expect(Eof)?;
        assert!(multisig_path_reencoded.exists());
        let multisig_pub_path_reencoded = temp.path().join("multisigwalletpubreencoded.json");
        println!("---> Generating pub json for reencoded multisig wallet");
        let mut s = run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "multisig-open",
            "--difficulty",
            "easy",
            multisig_path_reencoded.display().to_string().as_str(),
            "export-public-info",
            multisig_pub_path_reencoded.display().to_string().as_str(),
        ])?;
        s.expect("Password:")?;
        send_password(&mut s, multisigpassword_reencoded)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, multisigpassword_reencoded)?;
        s.expect(Eof)?;
        assert!(multisig_pub_path_reencoded.exists());
        let info_reencoded =
            MultisigJsonWalletPublicExportV0::from_path(&multisig_pub_path_reencoded)?;
        assert_eq!(info.to_string_pretty()?, info_reencoded.to_string_pretty()?);
    }
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_batch_generate_open_multisig_pub_json_descriptors() -> anyhow::Result<()> {
    use pretty_assertions::assert_eq;

    let temp = tempfile::tempdir()?;
    let wallet_path_prefix = temp.path().join("mywallet");
    let mypassword = "Super11Ultra&SAASD*()";
    let mynonduresspassword = "seedpass";

    println!("---> Will generate a batch of singlesig wallets");
    let mut s = run_cli(&[
        "--disable-internet-check",
        "--use-simple-theme",
        "singlesig-batch-generate-export",
        "--difficulty",
        "easy",
        "--enable-duress-wallet",
        "--wallets-quantity",
        "3",
        wallet_path_prefix.display().to_string().as_str(),
    ])?;
    s.expect("Do you want to pick one or more keyfiles?")?;
    send(&mut s, "n")?;
    s.expect("Continue without a keyfile?")?;
    send(&mut s, "y")?;
    s.expect("Password:")?;
    send_password(&mut s, mypassword)?;
    s.expect("Confirm password:")?;
    send_password(&mut s, mypassword)?;
    s.expect("Enter a non duress seed password")?;
    send_password(&mut s, mynonduresspassword)?;
    s.expect("Confirm password:")?;
    send_password(&mut s, mynonduresspassword)?;
    s.expect("Enter the non duress seed password again")?;
    send_password(&mut s, mynonduresspassword)?;
    s.expect(Eof)?;
    // In this test we use the singlesig public json as input for the multisig creation
    let pub_json_wallets = fs::read_dir(temp.path())?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|i| {
            i.file_name().to_string_lossy().starts_with("mywallet")
                && i.file_name().to_string_lossy().ends_with("pub.json")
        })
        .map(|i| i.path())
        .collect::<Vec<_>>();
    assert_eq!(pub_json_wallets.len(), 3);
    let multisig_path = temp.path().join("multisigwallet");
    let multisig_pub_path = temp.path().join("multisigwalletpub.json");
    let keyfile1 = temp.path().join("keyfile1");
    create_file("keyfile1".as_bytes(), &keyfile1)?;
    println!("---> Will generate a multisig wallet");
    let mut s = run_cli(&[
        "--disable-internet-check",
        "--use-simple-theme",
        "multisig-generate",
        "--difficulty",
        "easy",
        "--keyfile",
        keyfile1.display().to_string().as_str(),
        "--encrypted-wallet-output-file",
        multisig_path.display().to_string().as_str(),
        "2-of-3",
        pub_json_wallets[0].display().to_string().as_str(),
        pub_json_wallets[1].display().to_string().as_str(),
        pub_json_wallets[2].display().to_string().as_str(),
        "--json-output-file",
        multisig_pub_path.display().to_string().as_str(),
    ])?;
    let multisigpassword = "Super11Ultra!!!X";
    s.expect("Password:")?;
    send_password(&mut s, multisigpassword)?;
    s.expect("Confirm password:")?;
    send_password(&mut s, multisigpassword)?;
    s.expect(Eof)?;
    assert!(multisig_path.exists());
    assert!(multisig_pub_path.exists());
    let info = MultisigJsonWalletPublicExportV0::from_path(&multisig_pub_path)?;

    let wallets = fs::read_dir(temp.path())?
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|i| {
            i.file_name().to_string_lossy().starts_with("mywallet")
                && !i.file_name().to_string_lossy().ends_with(".json")
        })
        .map(|i| i.path())
        .collect::<Vec<_>>();
    assert_eq!(wallets.len(), 3);

    let multisig_pub_path2 = temp.path().join("multisigwalletpub2.json");
    println!("---> Opening encrypted multisig wallet");
    let mut s = run_cli(&[
        "--disable-internet-check",
        "--use-simple-theme",
        "multisig-open",
        "--difficulty",
        "easy",
        "--keyfile",
        keyfile1.display().to_string().as_str(),
        multisig_path.display().to_string().as_str(),
        "-i",
        wallets[0].display().to_string().as_str(),
        "-i",
        wallets[1].display().to_string().as_str(),
        "-i",
        wallets[2].display().to_string().as_str(),
        "export-public-info",
        multisig_pub_path2.display().to_string().as_str(),
    ])?;
    for i in 0..3 {
        println!("---> Opening signer wallet {i} for multisig operation");
        s.expect("Have you used a keyfile when generating this wallet?")?;
        send(&mut s, "n")?;
        s.expect("Select one (leave the default if unsure)")?;
        dialoguer_up_enter(&mut s)?;
        s.expect("Password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword)?;
        // As we are using the public json, they are for the non-duress wallet (the one with an empty password)
        s.expect("Enable duress feature for this wallet?")?;
        send(&mut s, "n")?;
    }
    s.expect("Password:")?;
    send_password(&mut s, multisigpassword)?;
    s.expect("Confirm password:")?;
    send_password(&mut s, multisigpassword)?;
    s.expect(Eof)?;
    assert!(multisig_pub_path2.exists());
    let info2 = MultisigJsonWalletPublicExportV0::from_path(&multisig_pub_path2)?;
    assert_eq!(info.to_string_pretty()?, info2.to_string_pretty()?);

    let multisig_pub_path3 = temp.path().join("multisigwalletpub3.json");
    println!("---> Opening pub json multisig wallet");
    let mut s = run_cli(&[
        "--disable-internet-check",
        "--use-simple-theme",
        "multisig-open",
        "--public-info",
        multisig_pub_path.display().to_string().as_str(),
        "-i",
        wallets[0].display().to_string().as_str(),
        "-i",
        wallets[1].display().to_string().as_str(),
        "-i",
        wallets[2].display().to_string().as_str(),
        "export-public-info",
        multisig_pub_path3.display().to_string().as_str(),
    ])?;
    for i in 0..3 {
        println!("---> Opening signer wallet {i} for multisig operation");
        s.expect("Have you used a keyfile when generating this wallet?")?;
        send(&mut s, "n")?;
        s.expect("Select one (leave the default if unsure)")?;
        dialoguer_up_enter(&mut s)?;
        s.expect("Password:")?;
        send_password(&mut s, mypassword)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, mypassword)?;
        // As we are using the public json, they are for the non-duress wallet (the one with an empty password)
        s.expect("Enable duress feature for this wallet?")?;
        send(&mut s, "n")?;
    }
    s.expect(Eof)?;
    assert!(multisig_pub_path3.exists());
    let info3 = MultisigJsonWalletPublicExportV0::from_path(&multisig_pub_path3)?;
    assert_eq!(info.to_string_pretty()?, info3.to_string_pretty()?);
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_sign_psbt_docs_example() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let signed_path = temp.path().join("signed.psbt");
    let sign = |input: &str, output: &std::path::Path| {
        run_cli(&[
            "--disable-internet-check",
            "--use-simple-theme",
            "singlesig-open",
            "--difficulty",
            "easy",
            "docs/examples/wallet.fk",
            "sign-psbt",
            input,
            output.display().to_string().as_str(),
        ])
    };

    // Refused without waiting for a password: nothing is typed here
    let mut default_sighash = open_psbt_file("docs/examples/unsigned.psbt".as_ref())?;
    let mut unproven = default_sighash.clone();
    unproven.inputs[0].non_witness_utxo = None;
    default_sighash.inputs[0].sighash_type = Some(TapSighashType::Default.into());
    for (psbt, name, message) in [
        (
            unproven,
            "unproven.psbt",
            "full previous transactions included",
        ),
        (
            default_sighash,
            "default.psbt",
            "accepts only on Taproot inputs",
        ),
    ] {
        let path = temp.path().join(name);
        save_psbt_file(&psbt, &path)?;
        let mut s = sign(&path.display().to_string(), &signed_path)?;
        let refusal = s.expect(Regex(format!("Password:|{message}")))?;
        assert_eq!(refusal.get(0), Some(message.as_bytes()));
        let screen = String::from_utf8_lossy(refusal.before());
        assert!(screen.contains("Input 0 ("), "{screen}");
        let end = s.expect(Eof)?;
        let remaining = String::from_utf8_lossy(end.before());
        assert!(!remaining.contains("Password:"), "{remaining}");
        assert!(!signed_path.exists());
    }

    let expected = fs::read("docs/examples/signed.psbt")?;
    for (version, input) in [
        (0, "docs/examples/unsigned.psbt"),
        (2, "tests/fixtures/unsigned-v2.psbt"),
    ] {
        let output = temp.path().join(format!("signed-v{version}.psbt"));
        let mut s = sign(input, &output)?;
        s.expect("Password:")?;
        send_password(&mut s, "Public-Frozenkrill-Example-42!")?;
        s.expect("Confirm password:")?;
        send_password(&mut s, "Public-Frozenkrill-Example-42!")?;
        s.expect("Fee: 0.00001000 BTC (1000 sats)")?;
        s.expect("The signed PSBT will be saved in binary format.")?;
        s.expect("Sign the transaction with the above outputs?")?;
        send(&mut s, "y")?;
        s.expect(Eof)?;
        let bytes = fs::read(output)?;
        assert!(bytes.starts_with(b"psbt\xff"));
        let signed = SigningPsbt::from_bytes(&bytes)?;
        assert_eq!(signed.version(), version);
        if version == 0 {
            assert_eq!(bytes, expected);
        } else {
            assert_eq!(signed.as_psbt().serialize(), expected);
        }
    }
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_interactive_reencode_keeps_network_without_prompt() -> anyhow::Result<()> {
    use pretty_assertions::assert_eq;

    let temp = tempfile::tempdir()?;
    fs::copy("docs/examples/wallet.fk", temp.path().join("wallet.fk"))?;
    let reencoded_path = temp.path().join("wallet_reencoded");
    let new_password = "Super11Ultra&ReencodeTest!";
    let keys = temp.path().join("keys");
    fs::create_dir(&keys)?;
    fs::write(keys.join("a"), "a keyfile")?;

    let mut s = run_cli_in(
        Some(temp.path()),
        &[
            "--disable-internet-check",
            "--use-simple-theme",
            "interactive",
            "--difficulty",
            "easy",
        ],
    )?;
    s.expect("Pick an option")?;
    send_line(&mut s, "jj")?;
    s.expect("Select")?;
    send_line(&mut s, "j")?;
    s.expect("Have you used a keyfile when generating this wallet?")?;
    send(&mut s, "n")?;
    s.expect("Enable duress feature for this wallet?")?;
    send(&mut s, "n")?;
    s.expect("Password:")?;
    send_password(&mut s, "Public-Frozenkrill-Example-42!")?;
    s.expect("Confirm password:")?;
    send_password(&mut s, "Public-Frozenkrill-Example-42!")?;
    s.expect("Pick an option")?;
    send_line(&mut s, "jjjj")?;
    s.expect("Do you want to pick one or more keyfiles?")?;
    send(&mut s, "y")?;
    s.expect("Select the keyfiles")?;
    send_line(&mut s, " ")?;
    s.expect("What's the type of the encrypted file?")?;
    send_line(&mut s, "")?;
    s.expect("Where to save the reencoded wallet?")?;
    send_line(&mut s, "")?;
    s.expect("Select one (leave the default if unsure)")?;
    dialoguer_up_enter(&mut s)?;
    let prompt = s.expect(Regex(
        "Pick a network|Enter a new password to encrypt the wallet",
    ))?;
    assert_eq!(
        prompt.get(0),
        Some(b"Enter a new password to encrypt the wallet".as_slice()),
        "unexpected network prompt during interactive reencode"
    );
    s.expect("Password:")?;
    send_password(&mut s, new_password)?;
    s.expect("Confirm password:")?;
    send_password(&mut s, new_password)?;
    s.expect("Wallet saved to")?;
    s.expect("Select another action?")?;
    send(&mut s, "y")?;
    s.expect("Pick an option")?;
    send_line(&mut s, "j")?;
    s.expect("Where to save the public info json?")?;
    // Among the keyfiles of the new wallet, which wouldn't open anymore
    send_line(&mut s, &("\x7f".repeat(300) + "keys/public.json"))?;
    s.expect("is inside the keyfile directory")?;
    drop(s);
    assert!(reencoded_path.exists());

    let exported_path = temp.path().join("public.json");
    let mut s = run_cli(&[
        "--disable-internet-check",
        "--use-simple-theme",
        "singlesig-open",
        "--difficulty",
        "easy",
        "--keyfile",
        keys.display().to_string().as_str(),
        reencoded_path.display().to_string().as_str(),
        "export-public-info",
        "--quantity",
        "1",
        exported_path.display().to_string().as_str(),
    ])?;
    s.expect("Password:")?;
    send_password(&mut s, new_password)?;
    s.expect("Confirm password:")?;
    send_password(&mut s, new_password)?;
    s.expect(Eof)?;
    let expected =
        SinglesigJsonWalletPublicExportV0::from_path("docs/examples/public.json".as_ref())?;
    let actual = SinglesigJsonWalletPublicExportV0::from_path(&exported_path)?;
    assert_eq!(actual.to_string_pretty()?, expected.to_string_pretty()?);
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_taproot_generate_reencode_and_sign() -> anyhow::Result<()> {
    const PASSWORD: &str = "Super11Ultra&Taproot!";
    let secp = Secp256k1::new();
    let common = ["--difficulty", "easy", "--password", PASSWORD];
    let flags = ["--script-type", "taproot", "--wallet-file-type"];
    let single = [&["singlesig-generate"], &common[..], &flags, &["compact"]].concat();
    let batch = ["singlesig-batch-generate-export", "--wallets-quantity", "1"];
    let batch = [&batch, &common[..], &flags, &["standard"]].concat();
    let interactive = [&["interactive"], &common[..]].concat();
    // What the interactive mode asks for, and the keys to answer with
    let answers = [
        ("Pick an option", "\n"),
        ("Where to save the encrypted output file?", "\n"),
        ("continue without keyfiles?", "y"),
        ("Where to save the public info json?", "\n"),
        ("How many receiving addresses", "\n"),
        ("How many words for the seed?", "\n"),
        ("What's the type of the encrypted file?", "\n"),
        ("Pick an option", "\n"),
        ("Pick a network", "\n"),
        ("Pick an address type", "j\n"),
        ("Pick an option", "\n"),
    ];
    let keyfiles_answer = &answers[2..3];
    for (args, answers, reencode_to) in [
        (interactive, &answers[..], None),
        (batch, keyfiles_answer, Some("compact")),
        (single, keyfiles_answer, Some("standard")),
    ] {
        let temp = tempfile::tempdir()?;
        let run = |args: &[&str]| {
            let global = ["--disable-internet-check", "--use-simple-theme"];
            run_cli_in(Some(temp.path()), &[&global, args].concat())
        };
        let mut s = run(&args)?;
        for (prompt, keys) in answers {
            s.expect(prompt)?;
            send(&mut s, keys)?;
        }
        s.expect(Eof)?;
        // The wallet's name is random, and its public info has the only extension
        let files = fs::read_dir(temp.path())?
            .map(|f| Ok(f?.file_name().into_string().unwrap()))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let find = |json| files.iter().find(|f| f.ends_with(".json") == json).unwrap();
        let (wallet, public) = (find(false), find(true));

        let info_text = fs::read_to_string(temp.path().join(public))?;
        let info: serde_json::Value = serde_json::from_str(&info_text)?;
        assert_eq!(info["script_type"], "taproot");
        assert_eq!(info["singlesig_derivation_path"], "86'/0'/0'");
        let Some(reencode_to) = reencode_to else {
            continue;
        };

        // Reencoding keeps the script type, so the exported wallet is the same
        let open = |wallet, action: &[&str]| {
            run(&[&["singlesig-open"], &common[..], &[wallet], action].concat())
        };
        let reencode = [&["reencode"], &common[..]].concat();
        let reencode = [&reencode[..], &["--wallet-file-type", reencode_to, "new"]].concat();
        open(wallet, &reencode)?.expect(Eof)?;
        open("new", &["export-public-info", "new.json"])?.expect(Eof)?;
        assert_eq!(fs::read_to_string(temp.path().join("new.json"))?, info_text);
        if reencode_to == "compact" {
            continue; // the other wallet does the rest
        }

        // Spend a coin to change without its previous transaction
        let descriptor = |name: &str, index| -> anyhow::Result<_> {
            let descriptor = info[name].as_str().unwrap();
            let descriptor = Descriptor::<DescriptorPublicKey>::from_str(descriptor)?;
            Ok(descriptor.at_derivation_index(index)?)
        };
        let coin = descriptor("singlesig_receiving_output_descriptor", 7)?;
        let change = descriptor("singlesig_change_output_descriptor", 2)?;
        let txout = |sats, script_pubkey| TxOut {
            value: Amount::from_sat(sats),
            script_pubkey,
        };
        let mut unsigned = Psbt::from_unsigned_tx(Transaction {
            version: transaction::Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: vec![txout(9_000, change.script_pubkey())],
        })?;
        unsigned.inputs[0].witness_utxo = Some(txout(10_000, coin.script_pubkey()));
        unsigned.update_input_with_descriptor(0, &coin)?;
        unsigned.update_output_with_descriptor(0, &change)?;
        save_psbt_file(&unsigned, &temp.path().join("unsigned.psbt"))?;
        let mut s = open("new", &["sign-psbt", "unsigned.psbt", "signed.psbt"])?;
        s.expect("Change (index 2) bc1p")?;
        s.expect("Fee: 0.00001000 BTC (1000 sats)")?;
        s.expect("Sign the transaction with the above outputs?")?;
        send(&mut s, "y")?;
        s.expect("Added 1 new signatures")?;
        s.expect(Eof)?;
        let mut signed = open_psbt_file(&temp.path().join("signed.psbt"))?;
        signed
            .finalize_mut(&secp)
            .map_err(|e| anyhow::anyhow!("{e:?}"))?;
        // Extracting checks the signature
        let tx = signed.extract(&secp)?;
        assert_eq!(tx.input[0].witness.len(), 1);

        // Its public info can't join a SegWit multisig, which is the default
        let multisig = [&["multisig-generate"], &common[..], &["--keyfile", public]].concat();
        let mut s = run(&[&multisig[..], &["2-of-2", public, public]].concat())?;
        s.expect("is the public info of a taproot wallet")?;
        s.expect(Eof)?;
    }
    Ok(())
}

#[cfg(feature = "cli_tests")]
const TAPROOT_PASSWORD: &str = "Super11Ultra&Taproot!";

#[cfg(feature = "cli_tests")]
fn run_taproot(dir: &std::path::Path, command: &str, args: &[&str]) -> anyhow::Result<Session> {
    let global = ["--disable-internet-check", "--use-simple-theme", command];
    let common = ["--difficulty", "easy", "--password", TAPROOT_PASSWORD];
    run_cli_in(Some(dir), &[&global, &common[..], args].concat())
}

/// Generates Taproot wallets, each with its public info in a .json file
#[cfg(feature = "cli_tests")]
fn generate_taproot_signers(dir: &std::path::Path, names: &[&str]) -> anyhow::Result<()> {
    let sessions = names.iter().map(|name| {
        let json = format!("{name}.json");
        let args = ["--script-type", "taproot", name, &json];
        let mut s = run_taproot(dir, "singlesig-generate", &args)?;
        s.expect("continue without keyfiles?")?;
        send(&mut s, "y")?;
        anyhow::Ok(s)
    });
    for s in sessions.collect::<Vec<_>>() {
        s?.expect(Eof)?;
    }
    Ok(())
}

/// Opens a multisig with some signers, whose passwords aren't arguments
#[cfg(feature = "cli_tests")]
fn open_taproot_multisig(
    dir: &std::path::Path,
    wallet: &str,
    signers: &[&str],
    action: &[&str],
) -> anyhow::Result<Session> {
    println!("---> Opening {wallet} with signers {signers:?} for {action:?}");
    // Only the content of a keyfile matters
    let keyfile = match dir.join("keys").is_dir() {
        true => "keys",
        false => "a.json",
    };
    let wallet = ["--keyfile", keyfile, wallet];
    let inputs: Vec<_> = signers.iter().flat_map(|signer| ["-i", signer]).collect();
    let public_info = &["--public-info"][..wallet[2].ends_with(".json").into()];
    let args = [&wallet, public_info, &inputs[..], action].concat();
    let mut s = run_taproot(dir, "multisig-open", &args)?;
    for signer in signers {
        let password = match *signer {
            "segwit" => "Public-Frozenkrill-Example-42!",
            _ => TAPROOT_PASSWORD,
        };
        s.expect("Have you used a keyfile when generating this wallet?")?;
        send(&mut s, "n")?;
        s.expect("Select one (leave the default if unsure)")?;
        dialoguer_up_enter(&mut s)?;
        s.expect("Password:")?;
        send_password(&mut s, password)?;
        s.expect("Confirm password:")?;
        send_password(&mut s, password)?;
        s.expect("Enable duress feature for this wallet?")?;
        send(&mut s, "n")?;
    }
    Ok(s)
}

/// Spends the receiving address 7 of an exported multisig to its change address 2, without the
/// previous transaction
#[cfg(feature = "cli_tests")]
fn spend_to_change(info: &serde_json::Value) -> anyhow::Result<Psbt> {
    let descriptor = |name: &str, index| -> anyhow::Result<_> {
        let descriptor = OutputDescriptor::from_str(info[name].as_str().unwrap())?;
        descriptor.at_derivation_index(index)
    };
    let coin = descriptor("receiving_output_descriptor", 7)?;
    let change = descriptor("change_output_descriptor", 2)?;
    let txout = |sats, script_pubkey| TxOut {
        value: Amount::from_sat(sats),
        script_pubkey,
    };
    let mut unsigned = Psbt::from_unsigned_tx(Transaction {
        version: transaction::Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![txout(9_000, change.script_pubkey())],
    })?;
    unsigned.inputs[0].witness_utxo = Some(txout(10_000, coin.script_pubkey()));
    unsigned.update_input_with_descriptor(0, &coin)?;
    unsigned.update_output_with_descriptor(0, &change)?;
    Ok(unsigned)
}

/// Confirms what `spend_to_change` made
#[cfg(feature = "cli_tests")]
fn confirm_spend_to_change(s: &mut Session) -> anyhow::Result<()> {
    s.expect("Change (index 2) bc1p")?;
    s.expect("Fee: 0.00001000 BTC (1000 sats)")?;
    s.expect("In total you sign for 0.00010000 BTC (1 of 1 inputs). 0.00009000 BTC comes back")?;
    s.expect("Sign the transaction with the above outputs?")?;
    send(s, "y")
}

/// The number of elements in the witness of the finalized PSBT, whose signatures are checked
#[cfg(feature = "cli_tests")]
fn witness_size(path: &std::path::Path, version: u32) -> anyhow::Result<usize> {
    let signed = SigningPsbt::from_bytes(&fs::read(path)?)?;
    assert_eq!(signed.version(), version);
    let mut signed = signed.as_psbt().clone();
    let secp = Secp256k1::new();
    signed
        .finalize_mut(&secp)
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    Ok(signed.extract(&secp)?.input[0].witness.len())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_taproot_multisig_generate_reencode_and_sign() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let run = |command: &str, args: &[&str]| run_taproot(temp.path(), command, args);
    generate_taproot_signers(temp.path(), &["a", "b", "c"])?;
    for (from, to) in [("wallet.fk", "segwit"), ("public.json", "segwit.json")] {
        fs::copy(format!("docs/examples/{from}"), temp.path().join(to))?;
    }

    let generate = |script_type, inputs: [&str; 3]| {
        let output = ["--encrypted-wallet-output-file", "multisig"];
        let json = ["--json-output-file", "multisig.json", "2-of-3"];
        let args = ["--keyfile", "a.json", "--script-type", script_type];
        run(
            "multisig-generate",
            &[&args[..], &output, &json, &inputs].concat(),
        )
    };
    let mut s = generate("taproot", ["a.json", "b.json", "segwit.json"])?;
    s.expect("is the public info of a segwit-native wallet")?;
    s.expect(Eof)?;
    assert!(!temp.path().join("multisig").exists());
    generate("taproot", ["a.json", "b.json", "c.json"])?.expect(Eof)?;
    let info_text = fs::read_to_string(temp.path().join("multisig.json"))?;
    let info: serde_json::Value = serde_json::from_str(&info_text)?;
    assert_eq!(info["script_type"], "taproot");
    let open = |wallet: &str, signers: &[&str], action: &[&str]| {
        open_taproot_multisig(temp.path(), wallet, signers, action)
    };
    // To the compact format and back, the exported wallet stays the same
    let mut wallet = "multisig";
    for (format, new) in [("compact", "small"), ("standard", "full")] {
        let options = [
            "reencode",
            "--difficulty",
            "easy",
            "--password",
            TAPROOT_PASSWORD,
        ];
        let action = ["--keyfile", "a.json", "--wallet-file-type", format, new];
        open(wallet, &[], &[&options[..], &action].concat())?.expect(Eof)?;
        let json = format!("{new}.json");
        open(new, &[], &["export-public-info", &json])?.expect(Eof)?;
        assert_eq!(fs::read_to_string(temp.path().join(json))?, info_text);
        wallet = new;
    }
    let refused = ["export-public-info", "refused.json"];
    let mut s = open("small", &["segwit"], &refused)?;
    s.expect("is a segwit-native wallet, but the multisig is taproot")?;
    s.expect(Eof)?;
    assert!(!temp.path().join("refused.json").exists());

    let unsigned = spend_to_change(&info)?;
    save_psbt_file(&unsigned, &temp.path().join("0-v0.psbt"))?;
    fs::write(temp.path().join("0-v2.psbt"), v2_of(&unsigned)?)?;
    let two_rounds = ["sign-psbt", "--round1-psbt-output-file", "1.psbt"];
    let two_rounds = [&two_rounds[..], &["0-v0.psbt", "2.psbt"]].concat();
    open("multisig.json", &[], &two_rounds)?.expect("Only a MuSig2 multisig is signed in two")?;
    for path in ["key", "script"] {
        let sign = ["sign-psbt", "--spend-path", path, "0-v0.psbt", "2.psbt"];
        open("multisig.json", &[], &sign)?.expect("--spend-path is only for a taproot-musig2")?;
    }
    // One signer after the other, and two at once
    for (version, wallet, sessions) in [
        (0, "multisig.json", &[&["a"][..], &["c"]][..]),
        (2, "small", &[&["b", "c"]]),
    ] {
        let mut from = format!("0-v{version}.psbt");
        for signers in sessions {
            let to = format!("{}{from}", signers.join(""));
            let mut s = open(wallet, signers, &["sign-psbt", &from, &to])?;
            confirm_spend_to_change(&mut s)?;
            s.expect(format!("Added {} new signatures", signers.len()))?;
            s.expect(Eof)?;
            from = to;
        }
        // Its witness also has an empty signature, the script and its control block
        assert_eq!(witness_size(&temp.path().join(from), version)?, 5);
    }
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_musig2_multisig_from_creation_to_spending() -> anyhow::Result<()> {
    const NONCES: &str = "PSBT with the nonces of all the signers";
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    generate_taproot_signers(dir, &["a", "b"])?;
    // Keys that select a file, among those whose names have an ending
    let pick = |name: &str, ending: &str| -> anyhow::Result<String> {
        let files = fs::read_dir(dir)?.map(|f| Ok(f?.file_name().into_string().unwrap()));
        let mut files = files.collect::<anyhow::Result<Vec<_>>>()?;
        files.retain(|f| f.ends_with(ending));
        files.sort();
        let position = files.iter().position(|f| f == name);
        let position = position.with_context(|| format!("no {name} in {files:?}"))?;
        Ok("j".repeat(position + 1) + "\n")
    };
    let answer = |s: &mut Session, answers: &[(&str, &str)]| -> anyhow::Result<()> {
        for (prompt, keys) in answers {
            s.expect(prompt)?;
            send(s, keys)?;
        }
        Ok(())
    };
    let alone = ["--script-type", "taproot-musig2", "1-of-1", "a.json"];
    run_taproot(dir, "multisig-generate", &alone)?.expect("needs at least two signers")?;
    // Refused before the question about keyfiles
    for command in ["singlesig-generate", "singlesig-batch-generate-export"] {
        run_taproot(dir, command, &alone[..2])?.expect("is only for multisigs")?;
    }

    let mut s = run_taproot(dir, "interactive", &[])?;
    answer(
        &mut s,
        &[
            ("Pick an option", "j\n"),
            ("Other", "jj\n"),
            ("How many total signatures", "2\n"),
            ("How many required signatures", "2\n"),
            ("Pick an address type", "jj\n"),
            ("There is no other way to spend", ""),
            ("(1/2)", &pick("a.json", "")?),
            ("(2/2)", &pick("b.json", "")?),
            ("Where to save the encrypted output file?", "\n"),
            ("Do you want to pick one or more keyfiles?", "n"),
            ("Continue without a keyfile?", "y"),
            ("Where to save the public info json?", "\n"),
            ("How many receiving addresses", "\n"),
            ("Pick a network", "\n"),
            ("What's the type of the encrypted file?", "\n"),
        ],
    )?;
    s.expect(Eof)?;
    let mut files = fs::read_dir(dir)?.map(|f| Ok(f?.file_name().into_string().unwrap()));
    let public = files.find(|f: &anyhow::Result<_>| matches!(f, Ok(f) if f.ends_with("_pub.json")));
    let public = public.context("no public info")??;
    let info_text = fs::read_to_string(dir.join(&public))?;
    let info: serde_json::Value = serde_json::from_str(&info_text)?;
    assert_eq!(info["script_type"], "taproot-musig2");

    // This one has a keyfile, as the helper expects
    let open = |wallet: &str, signers: &[&str], action: &[&str]| {
        open_taproot_multisig(dir, wallet, signers, action)
    };
    let options = ["--difficulty", "easy", "--password", TAPROOT_PASSWORD];
    let format = [
        "--keyfile",
        "a.json",
        "--wallet-file-type",
        "compact",
        "small",
    ];
    open(
        &public,
        &[],
        &[&["reencode"], &options[..], &format].concat(),
    )?
    .expect(Eof)?;
    open("small", &[], &["export-public-info", "small.json"])?.expect(Eof)?;
    assert_eq!(fs::read_to_string(dir.join("small.json"))?, info_text);

    let unsigned = spend_to_change(&info)?;
    save_psbt_file(&unsigned, &dir.join("v0.psbt"))?;
    fs::write(dir.join("v2.psbt"), v2_of(&unsigned)?)?;
    let first_round = |wallet: &str, signer: &str, from: &str, round1: &str, to: &str| {
        let sign = ["sign-psbt", "--round1-psbt-output-file", round1, from, to];
        let mut s = open(wallet, &[signer], &sign)?;
        confirm_spend_to_change(&mut s)?;
        s.expect("Saved the PSBT of the first round")?;
        s.expect("Do not snapshot, clone, or hibernate this machine")?;
        anyhow::Ok(s)
    };

    // The second signer starts from the PSBT that already has the nonce of the first one
    let mut a = first_round("small", "a", "v0.psbt", "a1.psbt", "a2.psbt")?;
    let mut b = run_taproot(dir, "interactive", &[])?;
    answer(
        &mut b,
        &[
            ("Pick an option", "jjj\n"),
            ("Select", &pick(&public, "")?),
            ("Open it as the public info of a multisig?", "y"),
            ("How many signers", "1\n"),
            ("Select", &pick("b", "")?),
            ("Have you used a keyfile when generating this wallet?", "n"),
            ("Select one (leave the default if unsure)", "k\n"),
            ("Enable duress feature for this wallet?", "n"),
        ],
    )?;
    for prompt in ["Password:", "Confirm password:"] {
        b.expect(prompt)?;
        send_password(&mut b, TAPROOT_PASSWORD)?;
    }
    answer(
        &mut b,
        &[
            ("Pick an option", "jjj\n"),
            ("Select a .psbt file", &pick("a1.psbt", ".psbt")?),
            ("Where to save the signed PSBT?", "\n"),
            ("Where to save the PSBT of the first round?", "\n"),
        ],
    )?;
    confirm_spend_to_change(&mut b)?;
    b.expect("Saved the PSBT of the first round")?;
    // Files that can't be used don't end the ceremony
    answer(&mut a, &[(NONCES, "missing.psbt\n")])?;
    a.expect("Error reading PSBT")?;
    answer(&mut a, &[(NONCES, "a1.psbt\n")])?;
    a.expect("lacks the public nonce")?;
    answer(&mut a, &[(NONCES, "a1_round1.psbt\n")])?;
    a.expect("Signed 1 inputs, and 0 of them")?;
    a.expect(Eof)?;
    answer(&mut b, &[(NONCES, "a2.psbt\n")])?;
    b.expect("Signed 1 inputs, and 1 of them")?;
    answer(&mut b, &[("Select another action?", "n")])?;
    b.expect(Eof)?;
    assert_eq!(witness_size(&dir.join("a1_signed.psbt"), 0)?, 1);

    // Without the confirmation there are no nonces. A coin that may be ours isn't called foreign
    let mut unnamed = unsigned.clone();
    let coin = OutputDescriptor::from_str(info["receiving_output_descriptor"].as_str().unwrap())?;
    let mut utxo = unnamed.inputs[0].witness_utxo.clone().unwrap();
    utxo.script_pubkey = coin.at_derivation_index(150)?.script_pubkey();
    unnamed.inputs.push(Default::default());
    unnamed.inputs[1].witness_utxo = Some(utxo);
    unnamed.unsigned_tx.input.push(TxIn::default());
    unnamed.unsigned_tx.input[1].previous_output.vout = 1;
    save_psbt_file(&unnamed, &dir.join("unnamed.psbt"))?;
    let sign = ["sign-psbt", "--round1-psbt-output-file", "n1.psbt"];
    let mut s = open(
        "small",
        &["a"],
        &[&sign[..], &["unnamed.psbt", "n2.psbt"]].concat(),
    )?;
    s.expect("Not signing input 1: the PSBT names no key of this wallet for it")?;
    answer(
        &mut s,
        &[("Sign the transaction with the above outputs?", "n")],
    )?;
    s.expect(Eof)?;
    unnamed.inputs.remove(0);
    unnamed.unsigned_tx.input.remove(0);
    save_psbt_file(&unnamed, &dir.join("unnamed1.psbt"))?;
    let only = [&sign[..], &["unnamed1.psbt", "n2.psbt"]].concat();
    let mut s = open("small", &["a"], &only)?;
    s.expect("the PSBT names no key of this wallet for it")?;
    s.expect("No input of this PSBT file could be matched to this wallet")?;
    s.expect(Eof)?;
    assert!(!dir.join("n1.psbt").exists() && !dir.join("n2.psbt").exists());

    // The same with version 2, where one of the signers gets something else to sign
    fs::create_dir(dir.join("keys"))?;
    fs::copy(dir.join("a.json"), dir.join("keys/a"))?;
    let mut a = first_round("small", "a", "v2.psbt", "c1.psbt", "c2.psbt")?;
    let mut b = first_round(&public, "b", "c1.psbt", "d1.psbt", "d2.psbt")?;
    let mut cancelled = first_round(&public, "b", "c1.psbt", "e1.psbt", "e2.psbt")?;
    // The signature isn't lost if it can't be saved where it should be
    fs::write(dir.join("c2.psbt"), "something else")?;
    answer(&mut a, &[(NONCES, "d1.psbt\n")])?;
    answer(&mut a, &[("Another place to save", "keys/c3.psbt\n")])?;
    a.expect("is inside the keyfile directory")?;
    // Like a drive with the keyfiles that was taken out
    fs::remove_dir_all(dir.join("keys"))?;
    answer(&mut a, &[("Another place to save", "c3.psbt\n")])?;
    a.expect(Eof)?;
    let signer = fs::read_to_string(dir.join("a.json"))?;
    let signer: serde_json::Value = serde_json::from_str(&signer)?;
    let signer = Xpub::from_str(signer["multisig_xpub"].as_str().unwrap())?.public_key;
    let saved = SigningPsbt::open(&dir.join("c3.psbt"))?;
    let fields = saved.as_psbt().inputs[0].unknown.keys();
    // Of type PSBT_IN_MUSIG2_PARTIAL_SIG
    let mut signatures = fields.filter(|field| field.type_value == 0x1c);
    let signature = signatures.next().context("no partial signature")?;
    assert!(signature.key.starts_with(&signer.serialize()) && signatures.next().is_none());
    let mut changed = SigningPsbt::open(&dir.join("d1.psbt"))?.as_psbt().clone();
    changed.unsigned_tx.output[0].value -= Amount::ONE_SAT;
    save_psbt_file(&changed, &dir.join("changed.psbt"))?;
    answer(&mut b, &[(NONCES, "changed.psbt\n")])?;
    b.expect("start again from the first round")?;
    b.expect(Eof)?;
    answer(&mut cancelled, &[(NONCES, "\n")])?;
    cancelled.expect("The secret nonces were erased")?;
    cancelled.expect(Eof)?;
    assert!(!dir.join("d2.psbt").exists() && !dir.join("e2.psbt").exists());

    // Both signers in the same session need a single round
    let mut s = open("small", &["a", "b"], &["sign-psbt", "v2.psbt", "both.psbt"])?;
    confirm_spend_to_change(&mut s)?;
    s.expect("Signed 1 inputs, and 1 of them")?;
    s.expect(Eof)?;
    assert_eq!(witness_size(&dir.join("both.psbt"), 2)?, 1);
    assert!(!dir.join("v2_round1.psbt").exists());
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_musig2_multisig_of_keys_without_origins() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    generate_taproot_signers(dir, &["a", "b"])?;
    for name in ["a", "b"] {
        let info = fs::read_to_string(dir.join(format!("{name}.json")))?;
        let info: serde_json::Value = serde_json::from_str(&info)?;
        let key = format!("{}/<0;1>/*", info["multisig_xpub"].as_str().unwrap());
        create_file(key.as_bytes(), &dir.join(format!("{name}.txt")))?;
    }
    let output = ["--encrypted-wallet-output-file", "multisig"];
    let json = ["--json-output-file", "multisig.json"];
    let options = ["--keyfile", "a.json", "--script-type", "taproot-musig2"];
    let keys = ["2-of-2", "a.txt", "b.txt"];
    let args = [&options[..], &output, &json, &keys].concat();
    run_taproot(dir, "multisig-generate", &args)?.expect(Eof)?;
    let info = fs::read_to_string(dir.join("multisig.json"))?;
    save_psbt_file(
        &spend_to_change(&serde_json::from_str(&info)?)?,
        &dir.join("unsigned.psbt"),
    )?;

    // All the signers make a single round, whatever is left from another attempt with two
    let left = dir.join("unsigned_round1.psbt");
    create_file(b"left", &left)?;
    let sign = ["sign-psbt", "unsigned.psbt", "signed.psbt"];
    let open =
        |signers: &[&str], action: &[&str]| open_taproot_multisig(dir, "multisig", signers, action);
    let two_rounds = ["sign-psbt", "--round1-psbt-output-file", "1.psbt"];
    let two_rounds = [&two_rounds[..], &sign[1..]].concat();
    let same = [&two_rounds[..2], &["signed.psbt"], &sign[1..]].concat();
    let by_script = [&["sign-psbt", "--spend-path", "script"], &sign[1..]].concat();
    // None of these gets to the review
    let refused = [
        (&["a", "b"][..], &by_script[..], "has no script path"),
        (
            &["a", "b"],
            &two_rounds,
            "only used when signing in two rounds",
        ),
        (&["a"], &sign, "already exists"),
        (&[], &two_rounds, "No signer is loaded"),
        // Whatever is left there
        (&[], &sign, "No signer is loaded"),
        (&["a"], &same, "must have different file names"),
    ];
    std::thread::scope(|scope| {
        let sessions = refused.map(|(signers, action, says)| {
            scope.spawn(move || anyhow::Ok(open(signers, action)?.expect(says).map(drop)?))
        });
        let mut results = sessions.into_iter().map(|s| s.join().unwrap());
        results.try_for_each(|result| result)
    })?;
    // The only path may be named too
    let by_key = [&["sign-psbt", "--spend-path", "key"], &sign[1..]].concat();
    let mut s = open(&["a", "b"], &by_key)?;
    confirm_spend_to_change(&mut s)?;
    s.expect("Signed 1 inputs, and 1 of them")?;
    s.expect(Eof)?;
    assert_eq!(witness_size(&dir.join("signed.psbt"), 0)?, 1);
    assert_eq!(fs::read(left)?, b"left");
    assert!(!dir.join("1.psbt").exists());
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_hybrid_multisig_spends_by_either_path() -> anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    generate_taproot_signers(dir, &["a", "b", "c"])?;
    let output = ["--encrypted-wallet-output-file", "multisig"];
    let json = ["--json-output-file", "multisig.json"];
    let options = ["--keyfile", "a.json", "--script-type", "taproot-musig2"];
    let keys = ["2-of-3", "a.json", "b.json", "c.json"];
    let args = [&options[..], &output, &json, &keys].concat();
    run_taproot(dir, "multisig-generate", &args)?.expect(Eof)?;
    let info: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(dir.join("multisig.json"))?)?;
    assert_eq!(info["script_type"], "taproot-musig2");
    let descriptor = info["receiving_output_descriptor"].as_str().unwrap();
    assert!(
        descriptor.contains(")/0/*,sortedmulti_a(2,["),
        "{descriptor}"
    );
    let unsigned = spend_to_change(&info)?;
    save_psbt_file(&unsigned, &dir.join("v0.psbt"))?;
    fs::write(dir.join("v2.psbt"), v2_of(&unsigned)?)?;
    let open = |wallet: &str, signers: &[&str], action: &[&str]| {
        open_taproot_multisig(dir, wallet, signers, action)
    };

    // All the signers use the key path if nothing else is asked for
    let sign = ["sign-psbt", "v2.psbt", "key.psbt"];
    let mut s = open("multisig", &["a", "b", "c"], &sign)?;
    confirm_spend_to_change(&mut s)?;
    s.expect("Signed 1 inputs, and 1 of them")?;
    s.expect(Eof)?;
    assert_eq!(witness_size(&dir.join("key.psbt"), 2)?, 1);

    // With some of them it has two rounds, unless they use the script
    let mut s = open("multisig", &["a"], &["sign-psbt", "v0.psbt", "no.psbt"])?;
    confirm_spend_to_change(&mut s)?;
    s.expect("by the script path, which needs only 2 signers")?;
    s.expect("PSBT with the nonces of all the signers")?;
    send(&mut s, "\n")?;
    s.expect("Cancelled")?;
    s.expect(Eof)?;
    let by_script = ["sign-psbt", "--spend-path", "script"];
    let two_rounds = ["--round1-psbt-output-file", "1.psbt", "v0.psbt", "no.psbt"];
    // Before the wallet is opened
    let two_rounds = [&by_script[..], &two_rounds].concat();
    open("multisig", &[], &two_rounds)?.expect("can't be used with --spend-path script")?;
    let unknown = ["sign-psbt", "--spend-path", "both", "v0.psbt", "no.psbt"];
    open("multisig", &[], &unknown)?.expect("unknown spend path: both")?;
    assert!(!dir.join("no.psbt").exists());
    for (signer, from, to) in [("c", "v2.psbt", "c.psbt"), ("a", "c.psbt", "ca.psbt")] {
        let files = [from, to];
        let mut s = open(
            "multisig.json",
            &[signer],
            &[&by_script[..], &files].concat(),
        )?;
        confirm_spend_to_change(&mut s)?;
        s.expect("Made 1 signatures for the script")?;
        s.expect(Eof)?;
    }
    assert_eq!(witness_size(&dir.join("ca.psbt"), 2)?, 5);
    // What others sign by the script isn't signed by the key
    let sign = ["sign-psbt", "c.psbt", "no.psbt"];
    open("multisig", &["a"], &sign)?.expect("already has signatures for the script path")?;

    // Interactively: a, a.json, b, b.json, c, c.json, c.psbt, ca.psbt, key.psbt, multisig,
    // multisig.json, v0.psbt, v0_round1.psbt and v2.psbt
    let mut s = run_taproot(dir, "interactive", &[])?;
    let mut answers = vec![
        ("Pick an option", "jjj\n"),
        ("Select", "jjjjjjjjjjj\n"),
        ("Open it as the public info of a multisig?", "y"),
        ("How many signers", "4\n"),
        ("This wallet takes at most 3 signers", ""),
        ("How many signers", "3\n"),
    ];
    let signer = |file| {
        [
            ("Select", file),
            ("Have you used a keyfile when generating this wallet?", "n"),
            ("Select one (leave the default if unsure)", "k\n"),
            ("Enable duress feature for this wallet?", "n"),
            ("Password:", TAPROOT_PASSWORD),
            ("Confirm password:", TAPROOT_PASSWORD),
        ]
    };
    answers.extend(["j\n", "jjj\n", "jjjjj\n"].iter().flat_map(|f| signer(*f)));
    answers.extend([
        ("Pick an option", "jjj\n"),
        ("Select a .psbt file", "jjjj\n"),
        ("Where to save the signed PSBT?", "\n"),
        ("How do you want to spend?", "j"),
        ("Fallback script path (2-of-3 recovery, 1 round)", "\n"),
    ]);
    for (prompt, keys) in answers {
        s.expect(prompt)?;
        if prompt.ends_with("assword:") {
            send_password(&mut s, keys)?;
        } else {
            send(&mut s, keys)?;
        }
    }
    confirm_spend_to_change(&mut s)?;
    s.expect("Made 3 signatures for the script")?;
    s.expect("Select another action?")?;
    send(&mut s, "n")?;
    s.expect(Eof)?;
    assert_eq!(witness_size(&dir.join("v0_signed.psbt"), 0)?, 5);
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_interactive_taproot_multisig_refuses_segwit_signers() -> anyhow::Result<()> {
    const KEYS: [&str; 3] = [
        "xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8",
        "xpub661MyMwAqRbcFW31YEwpkMuc5THy2PSt5bDMsktWQcFF8syAmRUapSCGu8ED9W6oDMSgv6Zz8idoc4a6mr8BDzTJY47LJhkJ8UB7WEGuduB",
        "xpub661MyMwAqRbcEZVB4dScxMAdx6d4nFc9nvyvH3v4gJL378CSRZiYmhRoP7mBy6gSPSCYk6SzXPTf3ND1cZAceL7SfJ1Z3GC8vBgp2epUt13",
    ];
    const PASSWORD: &str = "Super11Ultra&Taproot!";
    const SIGNER_PASSWORD: &str = "Public-Frozenkrill-Example-42!";
    let temp = tempfile::tempdir()?;
    for (n, key) in KEYS.iter().enumerate() {
        // Their depth and child number have to fit the origin. They don't change the addresses
        let mut key = Xpub::from_str(key)?;
        key.depth = 4;
        key.child_number = ChildNumber::from_hardened_idx(3)?;
        let key = format!("[0000000{n}/48'/0'/0'/3']{key}/<0;1>/*");
        create_file(key.as_bytes(), &temp.path().join(format!("{n}.txt")))?;
    }
    for (from, to) in [("public.json", "3.json"), ("wallet.fk", "4")] {
        fs::copy(format!("docs/examples/{from}"), temp.path().join(to))?;
    }
    let run = |answers: &[(&str, &str)]| -> anyhow::Result<Session> {
        let args = ["--disable-internet-check", "--use-simple-theme"];
        let interactive = [
            "interactive",
            "--difficulty",
            "easy",
            "--password",
            PASSWORD,
        ];
        let mut s = run_cli_in(Some(temp.path()), &[&args[..], &interactive].concat())?;
        for (prompt, keys) in answers {
            s.expect(prompt)?;
            if prompt.ends_with("assword:") {
                send_password(&mut s, keys)?;
            } else {
                send(&mut s, keys)?;
            }
        }
        Ok(s)
    };

    // The script type comes before the signers, so a wrong one can be replaced
    run(&[
        ("Pick an option", "j\n"),
        ("Other", "jj\n"),
        ("How many total signatures", "1\n"),
        ("How many required signatures", "1\n"),
        ("Pick an address type", "jj\n"),
        ("needs at least two signers", ""),
        ("Pick an address type", ""),
    ])?;
    run(&[
        ("Pick an option", "j\n"),
        ("Other", "\n"),
        ("Pick an address type", "j\n"),
        ("(1/3)", "jjjj\n"),
        ("is the public info of a segwit-native wallet", ""),
        ("try to open another file?", "y"),
        ("(1/3)", "j\n"),
        ("(2/3)", "jj\n"),
        ("(3/3)", "jjj\n"),
        ("Where to save the encrypted output file?", "\n"),
        ("Do you want to pick one or more keyfiles?", "n"),
        ("Continue without a keyfile?", "y"),
        ("Where to save the public info json?", "\n"),
        ("How many receiving addresses", "\n"),
        ("Pick a network", "\n"),
        ("What's the type of the encrypted file?", "\n"),
    ])?
    .expect(Eof)?;
    let public = fs::read_dir(temp.path())?
        .map(|f| Ok(f?.path()))
        .collect::<anyhow::Result<Vec<_>>>()?
        .into_iter()
        .find(|f| f.to_string_lossy().ends_with("_pub.json"))
        .unwrap();
    let info: serde_json::Value = serde_json::from_str(&fs::read_to_string(&public)?)?;
    assert_eq!(info["script_type"], "taproot");
    // The order of the keys in the text doesn't matter to the addresses, which come from
    // Bitcoin Core (see output_descriptor.rs, where the origins differ)
    assert_eq!(
        info["receiving_addresses"][0]["address"],
        "bc1pvw34kmc35yh42yxeyew396m2vn3fh72ey3yrn95ftfdq8wshxmuqlsev6m"
    );

    // The files are now 0.txt to 2.txt, 3.json, 4, the wallet and its public info
    // Someone may have put the public info in the place of the encrypted wallet
    let public = [("Pick an option", "jjj\n"), ("Select", "jjjjjjj\n")];
    let ask = "Open it as the public info of a multisig?";
    run(&[&public[..], &[(ask, "\n")]].concat())?.expect("wasn't opened")?;
    let mut s = run(&[
        public[0],
        public[1],
        (ask, "y"),
        ("How many signers", "1\n"),
        ("Select", "jjjjj\n"),
        ("Have you used a keyfile when generating this wallet?", "n"),
        ("Select one (leave the default if unsure)", "k\n"),
        ("Enable duress feature for this wallet?", "n"),
        ("Password:", SIGNER_PASSWORD),
        ("Confirm password:", SIGNER_PASSWORD),
        ("is a segwit-native wallet, but the multisig is taproot", ""),
        ("try to open another file?", "n"),
    ])?;
    s.expect("Aborting because we couldn't open all desired signers")?;
    s.expect(Eof)?;
    Ok(())
}

#[test]
#[cfg(feature = "cli_tests")]
fn test_multisig_keys_are_checked_before_the_password() -> anyhow::Result<()> {
    const KEY: &str = "xpub6DkFAXWQ2dHxr7LX1ByDVebj6u3C5KSKTVXWkiVKb3tdYfh9t7FhXzvUVSxNSikoVTRb2bGjvYoW8PqYBReMeswi3megtqDwRCeVs3vxMeH";
    let temp = tempfile::tempdir()?;
    for name in ["1", "2"] {
        let key = format!("[0000000{name}/48'/0'/0'/3']{KEY}/<0;1>/*");
        create_file(key.as_bytes(), &temp.path().join(name))?;
    }
    let mut s = run_cli_in(
        Some(temp.path()),
        &[
            "--disable-internet-check",
            "--use-simple-theme",
            "multisig-generate",
            "--script-type",
            "taproot",
            "--keyfile",
            "1",
            "2-of-2",
            "1",
            "2",
        ],
    )?;
    // A password prompt would wait forever
    s.set_expect_timeout(Some(Duration::from_secs(60)));
    s.expect("Can't derive the addresses of this multisig")?;
    s.expect(Eof)?;
    assert_eq!(fs::read_dir(temp.path())?.count(), 2);
    Ok(())
}

// Runs the program itself, which the emulated ARM tests of the CI can't do
#[test]
#[cfg(target_arch = "x86_64")]
fn test_new_wallets_refuse_an_empty_password() -> frozenkrill_core::anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    for (name, key) in [
        (
            "1.txt",
            "xpub6DkFAXWQ2dHxr7LX1ByDVebj6u3C5KSKTVXWkiVKb3tdYfh9t7FhXzvUVSxNSikoVTRb2bGjvYoW8PqYBReMeswi3megtqDwRCeVs3vxMeH",
        ),
        (
            "2.txt",
            "xpub6DoVLmGBDv79Cf4zbmBejc3iUfGfBEq4hDkvTeLkK2nBCCJ72WpTfDamDziVwaa7YXRSxbJiiR88NMyjchdE7UD9Gj9oGRPE4mQVumkWZD2",
        ),
    ] {
        std::fs::write(temp.path().join(name), format!("{key}/<0;1>/*"))?;
    }
    std::fs::write(temp.path().join("key"), "keyfile")?;
    let run = |password: &str, args: &str| -> std::io::Result<(bool, String)> {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_frozenkrill"))
            .current_dir(temp.path())
            .env("PASSWORD", password)
            .arg("--disable-internet-check")
            .args(args.split(' '))
            .stdin(std::process::Stdio::null())
            .output()?;
        let log = String::from_utf8_lossy(&output.stderr).into_owned();
        Ok((output.status.success(), log))
    };

    // A weak password only warns
    let mut logs = String::new();
    for args in [
        "singlesig-generate --difficulty easy --keyfile key singlesig",
        "multisig-generate --difficulty easy --keyfile key --encrypted-wallet-output-file multisig 2-of-2 1.txt 2.txt",
    ] {
        let (created, log) = run("wéak", args)?;
        assert!(created, "{args}: {log}");
        logs += &log;
    }
    let files = std::fs::read_dir(temp.path())?.count();
    let mut accepted = Vec::new();
    for args in [
        "singlesig-generate --difficulty easy --keyfile key new1",
        "multisig-generate --difficulty easy --keyfile key --encrypted-wallet-output-file new2 2-of-2 1.txt 2.txt",
        "singlesig-batch-generate-export --difficulty easy --keyfile key --wallets-quantity 1 new3",
        "singlesig-open --difficulty easy --keyfile key --password wéak singlesig reencode --password= --difficulty easy --keyfile key new4",
        "multisig-open --difficulty easy --keyfile key --password wéak multisig reencode --password= --difficulty easy --keyfile key new5",
    ] {
        let (created, log) = run("", args)?;
        if created {
            accepted.push(args);
        } else {
            assert!(log.contains("empty password"), "{args}: {log}");
        }
    }
    assert!(accepted.is_empty(), "accepted by {accepted:#?}");
    // PASSWORD opens the wallet, but the password of the new file has to be asked for
    for args in [
        "singlesig-open --difficulty easy --keyfile key singlesig reencode --difficulty easy --keyfile key new6",
        "multisig-open --difficulty easy --keyfile key multisig reencode --difficulty easy --keyfile key new7",
    ] {
        let (created, log) = run("wéak", args)?;
        assert!(
            !created && log.contains("failure reading password"),
            "{args}: {log}"
        );
    }
    assert_eq!(std::fs::read_dir(temp.path())?.count(), files);
    assert_eq!(logs.matches("password is very weak").count(), 2, "{logs}");
    assert_eq!(logs.matches("PASSWORD environment").count(), 2, "{logs}");
    assert_eq!(logs.matches("outside ASCII").count(), 2, "{logs}");
    Ok(())
}

// Runs the program itself, which the emulated ARM tests of the CI can't do
#[test]
#[cfg(all(unix, target_arch = "x86_64"))]
fn test_failed_write_leaves_no_wallet() -> frozenkrill_core::anyhow::Result<()> {
    let temp = tempfile::tempdir()?;
    std::fs::write(temp.path().join("key"), "keyfile")?;
    // A file size limit makes the write fail halfway, like a full disk
    let output = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 1; exec \"$@\"", "sh"])
        .arg(env!("CARGO_BIN_EXE_frozenkrill"))
        .args("--disable-internet-check singlesig-generate --difficulty easy --keyfile key --password weak --min-additional-padding-bytes 5000 --max-additional-padding-bytes 6000 wallet".split(' '))
        .current_dir(temp.path())
        .output()?;
    let log = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{log}");
    assert!(log.contains("failure saving encrypted wallet"), "{log}");
    assert!(!temp.path().join("wallet").exists(), "partial wallet left");
    Ok(())
}

/// A version 0 PSBT with one input and one output as version 2.
#[cfg(feature = "cli_tests")]
fn v2_of(psbt: &Psbt) -> anyhow::Result<Vec<u8>> {
    use frozenkrill_core::bitcoin::consensus::{Decodable, serialize};

    let field = |key: u8, value: Vec<u8>| [vec![1, key], serialize(&value)].concat();
    let tx = &psbt.unsigned_tx;
    let (input, output) = (&tx.input[0], &tx.output[0]);
    let v0 = psbt.serialize();
    // Skip the magic and the transaction, the only record of the global map
    let mut maps = &v0[5..];
    Vec::<u8>::consensus_decode(&mut maps)?;
    Vec::<u8>::consensus_decode(&mut maps)?;
    maps = &maps[1..];
    let mut rest = maps;
    while !Vec::<u8>::consensus_decode(&mut rest)?.is_empty() {
        Vec::<u8>::consensus_decode(&mut rest)?;
    }
    let input_map = &maps[..maps.len() - rest.len()];
    Ok([
        b"psbt\xff".to_vec(),
        field(0x02, serialize(&tx.version)),
        field(0x04, vec![1]),
        field(0x05, vec![1]),
        field(0xfb, serialize(&2u32)),
        vec![0],
        field(0x0e, serialize(&input.previous_output.txid)),
        field(0x0f, serialize(&input.previous_output.vout)),
        field(0x10, serialize(&input.sequence)),
        input_map.to_vec(),
        field(0x03, serialize(&output.value.to_sat())),
        field(0x04, output.script_pubkey.to_bytes()),
        rest.to_vec(),
    ]
    .concat())
}
