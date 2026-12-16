"""Mock network primitives the realizer stands up alongside a target app.

Each primitive is a small service that holds the flag behind a network
boundary, so a network-semantics vulnerability (SSRF-to-internal, cloud-metadata
credential theft, TLS-MITM, cross-service trust) can only be proven by relaying
through the app over the network -- never via a local shortcut.

The server implementations live in ``servers.py`` and run as containers of the
GraftyVul image itself (``python -m agents.lib.target_repositories.sidecars.servers
<kind> ...``); ``specs.py`` maps a declared :class:`~..topology.Primitive` to the
container spec the realizer runs.
"""
