/** Operating system files of the simulated Ubuntu 22.04 node: accounts, sudo, sshd, sysctl, modprobe and setuid binaries. */
import type { Vfs } from "./vfs";

const SYSTEM_USERS: [string, number, number, string, string, string][] = [
  ["root", 0, 0, "root", "/root", "/bin/bash"],
  ["daemon", 1, 1, "daemon", "/usr/sbin", "/usr/sbin/nologin"],
  ["bin", 2, 2, "bin", "/bin", "/usr/sbin/nologin"],
  ["sys", 3, 3, "sys", "/dev", "/usr/sbin/nologin"],
  ["sync", 4, 65534, "sync", "/bin", "/bin/sync"],
  ["man", 6, 12, "man", "/var/cache/man", "/usr/sbin/nologin"],
  ["lp", 7, 7, "lp", "/var/spool/lpd", "/usr/sbin/nologin"],
  ["mail", 8, 8, "mail", "/var/mail", "/usr/sbin/nologin"],
  ["www-data", 33, 33, "www-data", "/var/www", "/usr/sbin/nologin"],
  ["backup", 34, 34, "backup", "/var/backups", "/usr/sbin/nologin"],
  ["nobody", 65534, 65534, "nobody", "/nonexistent", "/usr/sbin/nologin"],
  ["_apt", 100, 65534, "", "/nonexistent", "/usr/sbin/nologin"],
  ["systemd-network", 101, 102, "systemd Network Management,,,", "/run/systemd", "/usr/sbin/nologin"],
  ["systemd-resolve", 102, 103, "systemd Resolver,,,", "/run/systemd", "/usr/sbin/nologin"],
  ["messagebus", 103, 104, "", "/nonexistent", "/usr/sbin/nologin"],
  ["systemd-timesync", 104, 105, "systemd Time Synchronization,,,", "/run/systemd", "/usr/sbin/nologin"],
  ["syslog", 105, 111, "", "/home/syslog", "/usr/sbin/nologin"],
  ["sshd", 106, 65534, "", "/run/sshd", "/usr/sbin/nologin"],
  ["tcpdump", 107, 113, "", "/nonexistent", "/usr/sbin/nologin"],
  ["etcd", 998, 998, "etcd user", "/var/lib/etcd", "/usr/sbin/nologin"],
  ["candidate", 1000, 1000, "", "/home/candidate", "/bin/bash"],
];

const GROUPS: [string, number, string][] = [
  ["root", 0, ""],
  ["daemon", 1, ""],
  ["bin", 2, ""],
  ["sys", 3, ""],
  ["adm", 4, "syslog"],
  ["tty", 5, ""],
  ["disk", 6, ""],
  ["lp", 7, ""],
  ["mail", 8, ""],
  ["man", 12, ""],
  ["sudo", 27, "candidate"],
  ["www-data", 33, ""],
  ["backup", 34, ""],
  ["shadow", 42, ""],
  ["users", 100, ""],
  ["systemd-network", 102, ""],
  ["systemd-resolve", 103, ""],
  ["messagebus", 104, ""],
  ["systemd-timesync", 105, ""],
  ["syslog", 111, ""],
  ["tcpdump", 113, ""],
  ["etcd", 998, ""],
  ["candidate", 1000, ""],
  ["nogroup", 65534, ""],
];

export const PASSWD = SYSTEM_USERS.map(([n, uid, gid, gecos, home, shell]) => `${n}:x:${uid}:${gid}:${gecos}:${home}:${shell}`).join("\n") + "\n";
export const GROUP = GROUPS.map(([n, gid, members]) => `${n}:x:${gid}:${members}`).join("\n") + "\n";
export const SHADOW = SYSTEM_USERS.map(([n]) => `${n}:${n === "candidate" ? "$y$j9T$Fq0a9cQ2mZ1vX8bN3kL7e.$3XlqUZsd0vY8n4TQ9bM1hGJkPj7cR2xWvA5yE6oN0iB" : "*"}:19737:0:99999:7:::`).join("\n") + "\n";

export const SUDOERS = `#
# This file MUST be edited with the 'visudo' command as root.
#
# Please consider adding local content in /etc/sudoers.d/ instead of
# directly modifying this file.
#
# See the man page for details on how to write a sudoers file.
#
Defaults	env_reset
Defaults	mail_badpass
Defaults	secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
Defaults	use_pty

# Host alias specification

# User alias specification

# Cmnd alias specification

# User privilege specification
root	ALL=(ALL:ALL) ALL

# Members of the admin group may gain root privileges
%admin ALL=(ALL) ALL

# Allow members of group sudo to execute any command
%sudo	ALL=(ALL:ALL) ALL

# See sudoers(5) for more information on "@include" directives:

@includedir /etc/sudoers.d
`;

const SUDOERS_README = `#
# The default /etc/sudoers file created on installation of the
# sudo  package now includes the directive:
#
# 	@includedir /etc/sudoers.d
#
# This will cause sudo to read and parse any files in the /etc/sudoers.d
# directory that do not end in '~' or contain a '.' character.
#
# Note that there must be at least one file in the sudoers.d directory (this
# one will do).
#
# Finally, please note that using the visudo command is the recommended way
# to update sudoers content, since it protects against many failure modes.
# See the man page for visudo and sudoers for more information.
#
`;

export const SSHD_CONFIG = `
# This is the sshd server system-wide configuration file.  See
# sshd_config(5) for more information.

# The strategy used for options in the default sshd_config shipped with
# OpenSSH is to specify options with their default value where
# possible, but leave them commented.  Uncommented options override the
# default value.

Include /etc/ssh/sshd_config.d/*.conf

#Port 22
#AddressFamily any
#ListenAddress 0.0.0.0
#ListenAddress ::

# Logging
#SyslogFacility AUTH
#LogLevel INFO

# Authentication:

#LoginGraceTime 2m
#PermitRootLogin prohibit-password
#StrictModes yes
#MaxAuthTries 6
#MaxSessions 10

#PubkeyAuthentication yes

# Expect .ssh/authorized_keys2 to be disregarded by default in future.
#AuthorizedKeysFile	.ssh/authorized_keys .ssh/authorized_keys2

# To disable tunneled clear text passwords, change to no here!
#PasswordAuthentication yes
#PermitEmptyPasswords no

# Change to yes to enable challenge-response passwords (beware issues with
# some PAM modules and threads)
KbdInteractiveAuthentication no

UsePAM yes

#AllowAgentForwarding yes
#AllowTcpForwarding yes
#GatewayPorts no
X11Forwarding yes
#PermitTTY yes
PrintMotd no
#TCPKeepAlive yes
#PermitUserEnvironment no
#ClientAliveInterval 0
#ClientAliveCountMax 3
#UseDNS no
#MaxStartups 10:30:100

# no default banner path
#Banner none

# Allow client to pass locale environment variables
AcceptEnv LANG LC_*

# override default of no subsystems
Subsystem	sftp	/usr/lib/openssh/sftp-server
`.trimStart();

const SYSCTL_CONF = `#
# /etc/sysctl.conf - Configuration file for setting system variables
# See /etc/sysctl.d/ for additional system variables.
# See sysctl.conf (5) for information.
#

#kernel.domainname = example.com

# Uncomment the following to stop low-level messages on console
#kernel.printk = 3 4 1 3

###################################################################
# Functions previously found in netbase
#

# Uncomment the next two lines to enable Spoof protection (reverse-path filter)
# Turn on Source Address Verification in all interfaces to
# prevent some spoofing attacks
#net.ipv4.conf.default.rp_filter=1
#net.ipv4.conf.all.rp_filter=1

# Uncomment the next line to enable TCP/IP SYN cookies
#net.ipv4.tcp_syncookies=1

# Uncomment the next line to enable packet forwarding for IPv4
#net.ipv4.ip_forward=1

###################################################################
# Additional settings - these settings can improve the network
# security of the host and prevent against some network attacks
# including spoofing attacks and man in the middle attacks through
# redirection. Some network environments, however, require that these
# settings are disabled so review and enable them as needed.
#
# Do not accept ICMP redirects (prevent MITM attacks)
#net.ipv4.conf.all.accept_redirects = 0
#net.ipv6.conf.all.accept_redirects = 0
# Do not send ICMP redirects (we are not a router)
#net.ipv4.conf.all.send_redirects = 0
#
# Log Martian Packets
#net.ipv4.conf.all.log_martians = 1
#
`;

const SYSCTL_D: Record<string, string> = {
  "10-kernel-hardening.conf": "# These settings are specific to hardening the kernel itself from attack\n# from userspace, rather than protecting userspace from other malicious\n# userspace things.\n#\n#\n# When an attacker is trying to exploit the local kernel, it is often\n# helpful to be able to examine where in memory the kernel, modules,\n# and data structures live. As such, kernel addresses should be treated\n# as sensitive information.\n#\n# Many files and interfaces contain these addresses (e.g. /proc/kallsyms,\n# /proc/modules, etc), and this setting can censor the addresses. A value\n# of \"0\" allows all users to see the kernel addresses. A value of \"1\"\n# limits visibility to the root user, and \"2\" blocks even the root user.\nkernel.kptr_restrict = 1\n",
  "10-network-security.conf": "\n# Turn on Source Address Verification in all interfaces to\n# prevent some spoofing attacks.\nnet.ipv4.conf.default.rp_filter=2\nnet.ipv4.conf.all.rp_filter=2\n",
  "10-ptrace.conf": "# The PTRACE system is used for debugging.  With it, a single user process\n# can attach to any other dumpable process owned by the same user.\nkernel.yama.ptrace_scope = 1\n",
  "k8s.conf": "net.bridge.bridge-nf-call-iptables  = 1\nnet.bridge.bridge-nf-call-ip6tables = 1\nnet.ipv4.ip_forward                 = 1\n",
  "README.sysctl": "Kernel system variables configuration files\n\nFiles found under the /etc/sysctl.d directory that end with .conf are\nparsed within sysctl(8) at boot time.  If you want to set kernel variables\nyou can either edit /etc/sysctl.conf or make a new file.\n\nThe filename isn't important, but don't make it a package name as it may clash\nwith something the package builder needs later. It must end with .conf though.\n\nMy personal preference would be for local system settings to go into\n/etc/sysctl.d/local.conf but as long as you follow the rules for the names\nof the file, anything will work. See sysctl.conf(8) man page for details\nof the format.\n\nAfter making any changes, please run \"service procps reload\" (or, from\na Debian package maintainer script \"deb-systemd-invoke restart procps.service\").\n",
};

const MODPROBE_BLACKLIST = `# This file lists those modules which we don't want to be loaded by
# alias expansion, usually so some other driver will be loaded for the
# device instead.

# evbug is a debug tool that should be loaded explicitly
blacklist evbug

# these drivers are very simple, the HID drivers are usually preferred
blacklist usbmouse
blacklist usbkbd

# replaced by e100
blacklist eepro100

# replaced by tulip
blacklist de4x5
`;

/** setuid/setgid binaries shipped by Ubuntu: these are expected and must keep their bits. */
export const SETUID_BINARIES: Record<string, string> = {
  "/usr/bin/passwd": "4755",
  "/usr/bin/sudo": "4755",
  "/usr/bin/su": "4755",
  "/usr/bin/mount": "4755",
  "/usr/bin/umount": "4755",
  "/usr/bin/chsh": "4755",
  "/usr/bin/chfn": "4755",
  "/usr/bin/gpasswd": "4755",
  "/usr/bin/newgrp": "4755",
  "/usr/bin/fusermount3": "4755",
  "/usr/lib/openssh/ssh-keysign": "4755",
  "/usr/lib/dbus-1.0/dbus-daemon-launch-helper": "4754",
  "/usr/bin/chage": "2755",
  "/usr/bin/expiry": "2755",
  "/usr/bin/crontab": "2755",
  "/usr/bin/ssh-agent": "2755",
};

/** Ordinary binaries a lab may tamper with (e.g. by adding a setuid bit). */
const PLAIN_BINARIES = ["/usr/bin/find", "/usr/bin/vim.basic", "/usr/bin/python3.10", "/usr/bin/bash", "/usr/bin/cp", "/usr/bin/tar", "/usr/bin/less", "/usr/bin/env", "/usr/bin/nano", "/usr/bin/awk"];

export function seedHostFiles(vfs: Vfs, binary: (label: string) => string): void {
  vfs.put("/etc/passwd", PASSWD);
  vfs.put("/etc/group", GROUP);
  vfs.put("/etc/shadow", SHADOW, "640", "root:shadow");
  vfs.put("/etc/gshadow", GROUP.replace(/:x:\d+:/g, ":!::"), "640", "root:shadow");
  vfs.put("/etc/login.defs", "MAIL_DIR        /var/mail\nPASS_MAX_DAYS\t99999\nPASS_MIN_DAYS\t0\nPASS_WARN_AGE\t7\nUID_MIN\t\t\t 1000\nUID_MAX\t\t\t60000\nGID_MIN\t\t\t 1000\nGID_MAX\t\t\t60000\nUMASK\t\t022\nUSERGROUPS_ENAB yes\nENCRYPT_METHOD SHA512\n");
  vfs.put("/etc/default/useradd", "# Default values for useradd(8)\nSHELL=/bin/sh\n# GROUP=100\n# HOME=/home\n# INACTIVE=-1\n# EXPIRE=\n# SKEL=/etc/skel\n# CREATE_MAIL_SPOOL=no\n");
  vfs.put("/etc/skel/.bashrc", "# ~/.bashrc: executed by bash(1) for non-login shells.\n");
  vfs.put("/etc/skel/.profile", "# ~/.profile: executed by the command interpreter for login shells.\n");
  vfs.mkdirp("/var/mail", "2775", "root:mail");
  vfs.put("/etc/sudoers", SUDOERS, "440");
  vfs.mkdirp("/etc/sudoers.d", "750");
  vfs.put("/etc/sudoers.d/README", SUDOERS_README, "440");
  vfs.put("/etc/ssh/sshd_config", SSHD_CONFIG);
  vfs.mkdirp("/etc/ssh/sshd_config.d");
  vfs.put("/etc/ssh/ssh_host_ed25519_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n-----END OPENSSH PRIVATE KEY-----\n", "600");
  vfs.put("/etc/ssh/ssh_host_ed25519_key.pub", "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHk8bW1zY3JpcHQtaG9zdC1rZXk root@controlplane\n");
  vfs.put("/etc/sysctl.conf", SYSCTL_CONF);
  for (const [name, content] of Object.entries(SYSCTL_D)) vfs.put(`/etc/sysctl.d/${name}`, content);
  vfs.put("/etc/sysctl.d/99-sysctl.conf", SYSCTL_CONF);
  vfs.put("/etc/modules-load.d/k8s.conf", "overlay\nbr_netfilter\n");
  vfs.put("/etc/modules", "# /etc/modules: kernel modules to load at boot time.\n#\n# This file contains the names of kernel modules that should be loaded\n# at boot time, one per line. Lines beginning with \"#\" are ignored.\n");
  vfs.put("/etc/modprobe.d/blacklist.conf", MODPROBE_BLACKLIST);
  vfs.put("/etc/modprobe.d/iwlwifi.conf", "# /etc/modprobe.d/iwlwifi.conf\n# iwlwifi will dyamically load either iwldvm or iwlmvm depending on the\n# microcode file installed on the system.\nremove iwlwifi \\\n(/sbin/lsmod | grep -o -e ^iwlmvm -e ^iwldvm -e ^iwlwifi | xargs /sbin/rmmod) \\\n&& /sbin/modprobe -r mac80211\n");
  vfs.mkdirp("/etc/ufw");
  vfs.put("/etc/ufw/ufw.conf", "# /etc/ufw/ufw.conf\n#\n\n# Set to yes to start on boot. If setting this remotely, be sure to add a rule\n# to allow your remote connection before starting ufw. Eg: 'ufw allow 22/tcp'\nENABLED=no\n\n# Please use the 'ufw' command to set the loglevel. Eg: 'ufw logging medium'.\n# See 'man ufw' for details.\nLOGLEVEL=low\n");
  for (const [path, mode] of Object.entries(SETUID_BINARIES)) vfs.put(path, binary(path.split("/").pop()!), mode);
  for (const path of PLAIN_BINARIES) vfs.put(path, binary(path.split("/").pop()!), "755");
}
