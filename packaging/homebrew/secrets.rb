# Homebrew formula (builds the CLI + daemon from source). Distribution is
# Developer-ID/direct-download, not the Mac App Store (RESEARCH §2).
# The GUI ships separately as a notarized Secrets.app / DMG.
class Secrets < Formula
  desc "Hardware-backed secrets manager (Secure Enclave / YubiKey + presence)"
  homepage "https://github.com/zemse/secrets"
  url "https://github.com/zemse/secrets/archive/refs/tags/v0.0.0.tar.gz"
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"
  license any_of: ["MIT", "Apache-2.0"]

  depends_on "rust" => :build

  def install
    system "cargo", "install", "--locked", "--root", prefix, "--path", "crates/secrets-bin"
    system "cargo", "install", "--locked", "--root", prefix, "--path", "crates/secretsd"
  end

  test do
    assert_match "secrets", shell_output("#{bin}/secrets --help")
  end
end
