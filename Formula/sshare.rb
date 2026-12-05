# This file is regenerated on each release by .github/workflows/release.yml.
class Sshare < Formula
  desc "Share team secrets with SSH keys: encrypt to public keys, decrypt with your private key"
  homepage "https://github.com/misteral/sshare"
  version "0.8.0"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/misteral/sshare/releases/download/v0.8.0/sshare-0.8.0-aarch64-apple-darwin.tar.gz"
      sha256 "9713b51f0b8c6466883ccd2511134b9d065a1c57afeaaaf074eecc858a924507"
    end
    on_intel do
      url "https://github.com/misteral/sshare/releases/download/v0.8.0/sshare-0.8.0-x86_64-apple-darwin.tar.gz"
      sha256 "6a536220d73fe3a441eea183eb89bf45748bd39a6b487390f1dc586fcd645779"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/misteral/sshare/releases/download/v0.8.0/sshare-0.8.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "25c49329aad90e9daf743e690b3ccdbf10765e75c9e5e155aa3cdca59591fc47"
    end
    on_intel do
      url "https://github.com/misteral/sshare/releases/download/v0.8.0/sshare-0.8.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "6784bfab51ae0be10322957f94d7819ea420b58b72891c8cae94da7322d2b785"
    end
  end

  def install
    bin.install "sshare"
  end

  def caveats
    <<~EOS
      sshare 0.8 adds per-secret recipients (add --to, grant, revoke,
      ls --recipients) and a new on-disk blob header (sshare/2).

        1. Have every member of a vault upgrade to 0.8 before anyone runs
           add/grant/revoke/rekey. An older client would print the new header
           along with a secret's value.
        2. Coming from before 0.7: in each vault, review and migrate secrets:
             sshare git pull
             sshare rekey
           If it stops and lists "legacy" (unbound) blobs, check every name is one
           you expect (remove an unexpected one with: sshare rm NAME), then:
             sshare rekey --migrate-legacy
             sshare git push
           A vault that has members but no signature yet needs: sshare member sign
        3. Rotate a restricted secret with an explicit --to (revoke prints it).

      Fresh install: nothing to do. 0.7.x blobs keep working and are upgraded
      by the next add/rekey.
      Details: https://github.com/misteral/sshare/blob/main/CHANGELOG.md
    EOS
  end

  test do
    assert_match "sshare", shell_output("#{bin}/sshare --version")
  end
end
