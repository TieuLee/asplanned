# Homebrew formula. Install with:
#   brew tap geek0ps/asplanned https://github.com/geek0ps/asplanned
#   brew install asplanned
class Asplanned < Formula
  desc "Run terraform apply with AWS credentials limited to the reviewed plan"
  homepage "https://github.com/geek0ps/asplanned"
  url "https://github.com/geek0ps/asplanned/archive/refs/tags/v0.1.0-alpha.5.tar.gz"
  sha256 "894ca7f15ba9e26c8c0dcb7582f546a3290af2684c1157e2f999dc0b6bcaec71"
  license "Apache-2.0"
  head "https://github.com/geek0ps/asplanned.git", branch: "main"

  depends_on "go" => :build

  def install
    system "go", "build", *std_go_args(ldflags: "-X main.version=v#{version}"), "./cmd/asplanned"
  end

  test do
    assert_match "v#{version}", shell_output("#{bin}/asplanned version")
  end
end
