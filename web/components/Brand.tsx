import Link from "next/link";
import { Activity } from "lucide-react";

export function Brand({ href = "/" }: { href?: string }) {
  return (
    <Link href={href} className="brand" aria-label="Runflect home">
      <span className="brand-mark"><Activity size={19} strokeWidth={1.8} aria-hidden="true" /></span>
      <span>runflect<span className="brand-period">.</span></span>
    </Link>
  );
}
