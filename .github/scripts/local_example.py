"""Write local-example.yaml and local-package.yaml: example.yaml built from this checkout.

example.yaml pulls the package, and the package pulls the component, from GitHub, as a user
would. CI must build the code under test instead, so this swaps both for local paths.
"""
import pathlib
import sys

root = pathlib.Path(sys.argv[1]).resolve()

package = (root / "packages/tailscale/tailscale.yaml").read_text()
git_source = (
    "  - source:\n"
    "      type: git\n"
    "      url: https://github.com/shanelord01/esphome-tailcat.git\n"
    "      ref: main\n"
)
local_source = f"  - source:\n      type: local\n      path: '{root / 'components'}'\n"
if package.count(git_source) != 1:
    sys.exit("packages/tailscale/tailscale.yaml: external_components source not found")
(root / "local-package.yaml").write_text(package.replace(git_source, local_source))

example = (root / "example.yaml").read_text()
remote_package = (
    "  tailscale:\n"
    "    url: https://github.com/shanelord01/esphome-tailcat\n"
    "    ref: main\n"
    "    refresh: always\n"
    "    files:\n"
    "      - packages/tailscale/tailscale.yaml\n"
)
if example.count(remote_package) != 1:
    sys.exit("example.yaml: packages block not found")
(root / "local-example.yaml").write_text(
    example.replace(remote_package, "  tailscale: !include local-package.yaml\n"))
