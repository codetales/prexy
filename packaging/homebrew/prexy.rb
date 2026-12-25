# Template of the Homebrew formula in codetales/homebrew-tap (Formula/prexy.rb).
# Edit it here: the release workflow fills in the version and checksums with
# packaging/homebrew/render.sh and pushes the result to the tap.
class Prexy < Formula
  desc "Authorization proxy between the Rex client and untrusted Rex servers"
  homepage "https://github.com/codetales/prexy"
  version "@VERSION@"
  license "MIT"

  on_macos do
    on_arm do
      url "https://github.com/codetales/prexy/releases/download/v@VERSION@/prexy_@VERSION@_darwin_arm64.tar.gz"
      sha256 "@SHA256_DARWIN_ARM64@"
    end
    on_intel do
      url "https://github.com/codetales/prexy/releases/download/v@VERSION@/prexy_@VERSION@_darwin_amd64.tar.gz"
      sha256 "@SHA256_DARWIN_AMD64@"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/codetales/prexy/releases/download/v@VERSION@/prexy_@VERSION@_linux_arm64.tar.gz"
      sha256 "@SHA256_LINUX_ARM64@"
    end
    on_intel do
      url "https://github.com/codetales/prexy/releases/download/v@VERSION@/prexy_@VERSION@_linux_amd64.tar.gz"
      sha256 "@SHA256_LINUX_AMD64@"
    end
  end

  def install
    bin.install "prexy"
  end

  def caveats
    on_macos do
      <<~EOS
        prexy does not start by itself. Write ~/.config/prexy/config.toml, then
        install and start its LaunchAgent:
          prexy setup

        After `brew upgrade prexy`, restart it to run the new version:
          prexy start

        Before `brew uninstall prexy`, stop it and remove the LaunchAgent:
          prexy stop
          rm ~/Library/LaunchAgents/local.prexy.plist
      EOS
    end
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/prexy version")
  end
end
