{
  description = "frozenkrill developer shells for musl releases and native builds";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # The main nixpkgs pin has dropped Intel macOS support.
    nixpkgs-intel-macos.url = "github:NixOS/nixpkgs/nixpkgs-26.05-darwin";
    # Lean for the proofs, apart from the pin that the release builds use.
    nixpkgs-lean.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, nixpkgs-intel-macos, flake-utils, rust-overlay, ... }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        useMusl = system == "x86_64-linux";
        nixpkgsForSystem = if system == "x86_64-darwin" then nixpkgs-intel-macos else nixpkgs;
        pkgs = import nixpkgsForSystem {
          inherit system;
          overlays = nixpkgs.lib.optionals useMusl [ (import rust-overlay) ];
        };

        # The native nixpkgs rustc does not ship the musl standard library.
        rustToolchain = pkgs.rust-bin.stable.latest.default.override {
          extensions = [ "rust-src" "rust-analyzer" ];
          targets = [ "x86_64-unknown-linux-musl" ];
        };
        muslCC = pkgs.pkgsStatic.stdenv.cc;
        muslLinker = "${muslCC}/bin/${muslCC.targetPrefix}cc";
      in
      {
        devShells.default = pkgs.mkShell ({
          packages = with pkgs; [ bashInteractive ] ++ (if useMusl then [
            rustToolchain
            pkg-config
            muslCC
          ] else [
            rustc
            cargo
            rustfmt
            clippy
            rust-analyzer
            pkg-config
          ]) ++ [
            cargo-edit
            cargo-audit
            cargo-deny
          ];
        } // (if useMusl then {
          CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER = muslLinker;
          CC_x86_64_unknown_linux_musl = muslLinker;
        } else {
          CARGO_BUILD_TARGET = pkgs.stdenv.hostPlatform.rust.rustcTarget;
          RUST_SRC_PATH = "${pkgs.rustPlatform.rustLibSrc}";
        }));
      }
    );
}
