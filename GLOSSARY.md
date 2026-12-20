# esphome-tailcat

An ESPHome device that is on a Tailscale tailnet and is also a Tailcat server, so clients with no Tailscale account can reach it.

## Networks

**Tailnet**:
A private Tailscale network the device joins with an auth key, run by a control server (Tailscale's or Headscale).
_Avoid_: Tailscale network, VPN

**Tailcat**:
Tailscale's way for a client to reach a server by an address alone, with no account and no control server.
_Avoid_: Tailscale share, public link

**Side by side**:
The tailnet and Tailcat running on one device at the same time, each working when the other does not.
_Avoid_: dual mode, both mode, hybrid

**Upstream**:
CamM2325/microlink, the Tailscale client library this project builds on and sends fixes back to.
_Avoid_: base, vendor, Csontikka's fork

**Saved auth key**:
A tailnet auth key stored on the device at run time, through the auth key entity, rather than in the YAML.
_Avoid_: NVS key, runtime key

## Ends

**Tailnet peer**:
Another node on the tailnet, such as Home Assistant at home.
_Avoid_: peer (alone), node

**Tailcat client**:
A phone or computer reaching the device by its Tailcat address, such as the Openarc remote app.
_Avoid_: peer, Tailcat peer, user

## Identity

**Tailcat identity**:
The device's own Tailcat keys, made on the device and never shared with or changed by the tailnet.
_Avoid_: node key, Tailcat key (alone)

**Tailcat address**:
The string a Tailcat client uses to reach the device. It names the Tailcat identity and one Tailcat region, and is a secret.
_Avoid_: tc address, link, invite

## Relays

**Relay**:
A server that forwards a connection's encrypted packets when the two ends have no direct path.
_Avoid_: DERP (in user-facing text), proxy

**Home region**:
The tailnet relay region the device uses, picked by latency the way Tailscale's own client does.
_Avoid_: DERP region, preferred region

**Tailcat region**:
The one Tailcat relay region named in the Tailcat address.
_Avoid_: Tailcat home region, Tailcat DERP

**Failed region**:
A Tailcat region that is gone from Tailcat's relay map, or that the device cannot reach while its internet works.
_Avoid_: dead relay, down region

## Pairing

**Re-pair**:
Moving the device to a new Tailcat region while keeping its Tailcat identity, which gives it a new Tailcat address that existing Tailcat clients may still use.
_Avoid_: reset, re-key

**Identity reset**:
Replacing the Tailcat identity, which gives a new Tailcat address and makes every Tailcat client pair again from scratch.
_Avoid_: re-pair, factory reset (which also clears everything else)
