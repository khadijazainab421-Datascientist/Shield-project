import type { LucideIcon } from "lucide-react";
import {
  Activity,
  Bot,
  Bug,
  FileText,
  Globe,
  LayoutDashboard,
  ScanLine,
  Server,
  Settings,
} from "lucide-react";

/** `live` pages call the API; `soon` pages have no API behind them yet. */
export type NavStatus = "live" | "soon";

export interface NavItem {
  label: string;
  href: string;
  icon: LucideIcon;
  status: NavStatus;
}

export const NAV_ITEMS: NavItem[] = [
  { label: "Overview", href: "/", icon: LayoutDashboard, status: "live" },
  { label: "Assets", href: "/assets", icon: Globe, status: "live" },
  { label: "Website Scans", href: "/website-scans", icon: ScanLine, status: "soon" },
  { label: "Infrastructure", href: "/infrastructure", icon: Server, status: "soon" },
  { label: "Vulnerabilities", href: "/vulnerabilities", icon: Bug, status: "soon" },
  { label: "AI Security Analyst", href: "/ai-analyst", icon: Bot, status: "soon" },
  { label: "Reports", href: "/reports", icon: FileText, status: "soon" },
  { label: "Monitoring", href: "/monitoring", icon: Activity, status: "soon" },
  { label: "Settings", href: "/settings", icon: Settings, status: "live" },
];

export function activeNavItem(pathname: string): NavItem | undefined {
  return NAV_ITEMS.find((item) => (item.href === "/" ? pathname === "/" : pathname.startsWith(item.href)));
}
