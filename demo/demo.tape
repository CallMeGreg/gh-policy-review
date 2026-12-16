# VHS tape for the gh-policy-review demo.
#
# Prerequisites:
#   - Build and install the extension locally so `gh policy-review` resolves:
#       go build -o gh-policy-review .
#       gh extension install .
#   - Install VHS: https://github.com/charmbracelet/vhs
#
# Record the GIF with:
#   vhs demo/demo.tape

Output demo/demo.gif

Set Shell "zsh"
Set FontSize 18
Set Width 1200
Set Height 720
Set Padding 20
Set Theme "Dracula"

# Start from a clean, minimal prompt.
Hide
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Show

Type "gh policy-review --help"
Sleep 750ms
Enter
Sleep 4s

# Replace my-enterprise with an enterprise you own before recording.
Type "gh policy-review --enterprise my-enterprise --enterprise-only --output report.md"
Sleep 750ms
Enter
Sleep 15s
