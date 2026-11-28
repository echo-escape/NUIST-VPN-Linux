// FlClash 分流脚本，让发往南信大 SwordAgent 网关和指定 SSH 主机的流量绕过 TUN。
function main(config) {
  const dns = config.dns ?? {};
  const tun = config.tun ?? {};
  const filterMode = dns["fake-ip-filter-mode"] ?? "blacklist";

  if (filterMode !== "blacklist") {
    throw new Error("This profile script requires Fake IP blacklist mode.");
  }

  config.dns = {
    ...dns,
    "fake-ip-filter": [
      ...new Set([
        ...(dns["fake-ip-filter"] ?? []),
        "client.vpn.nuist.edu.cn",
      ]),
    ],
  };

  config.tun = {
    ...tun,
    "route-exclude-address": [
      ...new Set([
        ...(tun["route-exclude-address"] ?? []),
        "202.195.225.220/32",
        "10.255.252.52/32",
      ]),
    ],
  };

  return config;
}
