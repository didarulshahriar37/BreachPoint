export const NAV_ROUTES = [
  { label: "Overview", href: "/" },
  { label: "Targets & Assets", href: "/targets" },
  { label: "Assessments", href: "/assessments" },
  { label: "Findings", href: "/findings" },
  { label: "Reports", href: "/reports" },
  { label: "Settings", href: "/settings" },
];

export function isRouteActive(pathname, href) {
  if (href === "/") {
    return pathname === "/";
  }
  return pathname === href || pathname.startsWith(`${href}/`);
}

export function getRouteTitle(pathname) {
  const match = NAV_ROUTES.find((item) => isRouteActive(pathname, item.href));
  return match ? match.label : "Overview";
}
