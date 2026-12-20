# Written by release/homebrew.sh of https://github.com/rkivalin/dnsforge from
# its release/homebrew.rb, which is where a change to this formula is made.
class Dnsforge < Formula
  desc "Declarative DNS zone manager with Rhai scripting"
  homepage "https://github.com/rkivalin/dnsforge"
  url "https://github.com/rkivalin/dnsforge/archive/refs/tags/v@VERSION@.tar.gz"
  sha256 "@SHA256@"
  license "MIT"

  depends_on "rust" => :build

  def install
    ENV["DNSFORGE_VERSION"] = version.to_s
    system "cargo", "install", *std_cargo_args
    pkgshare.install "examples"
  end

  test do
    assert_equal "dnsforge #{version}\n", shell_output("#{bin}/dnsforge --version")
  end
end
