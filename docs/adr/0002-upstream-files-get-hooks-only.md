# Upstream files get small hooks only

Tailcat code lives in files of this project's own. Files that come from upstream get only short hook calls into that code, each one listed in the update check so a merge that drops it is caught. Upstream releases often, and every line changed inside an upstream file is upkeep and a merge conflict waiting to happen. Fixes to upstream's own bugs are offered upstream as pull requests and carried here only until upstream releases them.

## Considered options

- A private copy of upstream's relay client for Tailcat: no edits to upstream files, but every upstream relay fix would have to be copied across by hand.
- Two separate microlink instances: needs more than ten process-wide statics made per instance and about twice the memory.

## Consequences

- Region search (the device re-pairing when its Tailcat region leaves the relay map, and clients finding it in its new region) is this project's own code until Tailscale's Tailcat offers it (tailscale/tailcat issue #7). When it does, this project switches to theirs and drops its own.
