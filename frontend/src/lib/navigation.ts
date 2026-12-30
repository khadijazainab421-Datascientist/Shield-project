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

export interface NavItem {
  label: string;
  href: string;
  icon: LucideIcon;
}

export const NAV_ITEMS: NavItem[] = [
  { label: "Overview", href: "/", icon: LayoutDashboard },
  { label: "Assets", href: "/assets", icon: Globe },
  { label: "Website Scans", href: "/website-scans", icon: ScanLine },
  { label: "Infrastructure", href: "/infrastructure", icon: Server },
  { label: "Vulnerabilities", href: "/vulnerabilities", icon: Bug },
  { label: "AI Security Analyst", href: "/ai-analyst", icon: Bot },
  { label: "Reports", href: "/reports", icon: FileText },
  { label: "Monitoring", href: "/monitoring", icon: Activity },
  { label: "Settings", href: "/settings", icon: Settings },
];

export function activeNavItem(pathname: string): NavItem | undefined {
  return NAV_ITEMS.find((item) => (item.href === "/" ? pathname === "/" : pathname.startsWith(item.href)));
}
