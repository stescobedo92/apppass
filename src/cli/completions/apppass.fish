# Completion of apppass for fish. Load it in this shell with
#   apppass completions fish | source
# or in every new one by writing it to ~/.config/fish/completions/apppass.fish.

function __apppass_complete
    set -l before (commandline -opc)
    set -l current (commandline -ct)
    set -l candidates (command apppass __complete ":$current" $before[2..-1] 2>/dev/null)
    if test "$candidates[1]" = ":files"
        __fish_complete_path "$current"
    else
        # fish quotes what it inserts: a name is text, whatever it holds.
        printf '%s\n' $candidates
    end
end
complete -c apppass -f -a '(__apppass_complete)'
