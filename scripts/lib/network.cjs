"use strict";

// Networks made of Linux network namespaces: machines, a switch, home routers with NAT. Needs root.
// Nothing in them can reach the real network.

const { execFileSync, spawn } = require("node:child_process");

const run = (command, ...args) => execFileSync(command, args, { stdio: ["ignore", "pipe", "pipe"] });

class Network {
  constructor(name) {
    this.prefix = `swarm-${name}-`;
    this.machines = [];
    this.links = 0;
  }

  /** A machine without any connection. */
  machine(name) {
    const id = this.prefix + name;
    run("ip", "netns", "add", id);
    this.machines.push(id);
    const ip = (...args) => run("ip", "-n", id, ...args);
    const nft = (rules) => run("ip", "netns", "exec", id, "nft", rules);
    ip("link", "set", "lo", "up");
    return { id, ip, nft, command: ["ip", "netns", "exec", id] };
  }

  switch(name) {
    const device = this.machine(name);
    device.ip("link", "add", "br0", "type", "bridge");
    device.ip("link", "set", "br0", "up");
    return device;
  }

  /** Two machines at one switch, without any protection between them. */
  pair() {
    const wifi = this.switch("wifi");
    return ["one", "two"].map((name, i) => {
      const machine = this.machine(name);
      const cable = this.plug(machine, "eth0", `192.168.77.${i + 10}/24`, wifi);
      // WebRTC uses only the interface with the default route. The gateway itself isn't needed.
      machine.ip("route", "add", "default", "via", "192.168.77.1");
      return { machine, cable };
    });
  }

  /** Connects a machine to a switch. The cable can be pulled and put back. */
  plug(machine, port, address, device) {
    const cable = `v${process.pid % 10000}x${this.machines.length}x${++this.links}`.slice(0, 13);
    run("ip", "link", "add", `${cable}a`, "netns", machine.id, "type", "veth", "peer", "name",
      `${cable}b`, "netns", device.id);
    machine.ip("link", "set", `${cable}a`, "name", port);
    machine.ip("addr", "add", address, "dev", port);
    machine.ip("link", "set", port, "up");
    device.ip("link", "set", `${cable}b`, "master", "br0");
    device.ip("link", "set", `${cable}b`, "up");
    // Neither side's link goes down, as when a router or an access point loses its power supply.
    return {
      pull: () => device.ip("link", "set", `${cable}b`, "nomaster"),
      putBack: () => device.ip("link", "set", `${cable}b`, "master", "br0"),
    };
  }

  /** A home router: its machines get out with its address, and nobody gets in. */
  router(name, wanSwitch, wanAddress) {
    const router = this.machine(name);
    this.plug(router, "wan", wanAddress, wanSwitch);
    const home = this.switch(`${name}-home`);
    this.plug(router, "home", "192.168.1.1/24", home);
    run("ip", "netns", "exec", router.id, "sysctl", "-qw", "net.ipv4.ip_forward=1");
    router.nft(`
      table ip home {
        chain nat { type nat hook postrouting priority 100; oifname "wan" masquerade; }
        chain forward {
          type filter hook forward priority 0; policy drop;
          ct state established,related accept
          iifname "home" accept
        }
        chain input {
          type filter hook input priority 0;
          iifname "wan" ct state new drop
        }
      }`);
    return { router, home };
  }

  /** Every machine drops this share of all packets that arrive. */
  static lose(machine, percent) {
    machine.nft(`
      table inet loss {
        chain input {
          type filter hook input priority 0;
          iifname != "lo" numgen random mod 100 < ${percent} counter drop
        }
      }`);
  }

  static lost(machine) {
    const rules = run("ip", "netns", "exec", machine.id, "nft", "list", "table", "inet", "loss");
    return Number(/packets (\d+)/.exec(rules)[1]);
  }

  /** True if a TCP connection from a machine succeeds. */
  static reaches(machine, address, port) {
    const script = `require("net").connect(${port}, "${address}")
      .on("connect", () => process.exit(0)).on("error", () => process.exit(1));
      setTimeout(() => process.exit(1), 2000)`;
    try {
      run("ip", "netns", "exec", machine.id, process.execPath, "-e", script);
      return true;
    } catch {
      return false;
    }
  }

  static start(machine, args, env = {}) {
    return spawn("ip", ["netns", "exec", machine.id, process.execPath, ...args], {
      stdio: ["ignore", "inherit", "inherit"],
      env: { ...process.env, ...env },
    });
  }

  remove() {
    for (const id of this.machines) {
      try {
        run("ip", "netns", "del", id);
      } catch {
        // It is already gone.
      }
    }
  }
}

module.exports = { Network };
