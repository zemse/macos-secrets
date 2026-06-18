# Homebrew formula for the `secrets` hardware-backed secrets manager.
#
# This is a BINARY formula: it installs the Developer-ID-signed + notarized
# tarball built by packaging/macos/release.sh. We deliberately do NOT build from
# source here — a `brew`-compiled binary is unsigned, and the daemon's caller
# requirement (OU=F6243N2BNU) would reject it at the socket. Distribution is
# direct-download / Developer ID, not the Mac App Store (RESEARCH §2).
#
# To publish: copy this file into the tap repo (zemse/homebrew-tap →
# Formula/secrets.rb), then bump `version`, `url`, and `sha256` each release
# (release.sh prints the sha256).
class Secrets < Formula
  desc "Hardware-backed secrets manager with a Touch ID-gated broker daemon"
  homepage "https://github.com/zemse/macos-secrets"
  version "0.1.0"
  license any_of: ["MIT", "Apache-2.0"]
  depends_on :macos

  on_arm do
    url "https://github.com/zemse/macos-secrets/releases/download/v#{version}/secrets-#{version}-aarch64-apple-darwin.tar.gz"
    sha256 "REPLACE_WITH_AARCH64_SHA256"
  end
  on_intel do
    url "https://github.com/zemse/macos-secrets/releases/download/v#{version}/secrets-#{version}-x86_64-apple-darwin.tar.gz"
    sha256 "REPLACE_WITH_X86_64_SHA256"
  end

  def install
    bin.install "secrets", "secretsd", "secrets-gui"
  end

  def caveats
    <<~EOS
      The `secrets` CLI auto-starts the `secretsd` broker daemon on first use and
      trusts its own installed path — no manual setup. Store and read:

        echo -n "postgres://localhost/db" | secrets set db/url --allow 5m
        secrets get db/url            # Touch ID prompt
        secrets run -s db/url -- ./your-app

      macOS only (hardware-backed Touch ID path). See `secrets --help`.
    EOS
  end

  test do
    assert_match "secrets", shell_output("#{bin}/secrets --help")
  end
end
