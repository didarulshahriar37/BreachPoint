import Image from "next/image";
import Link from "next/link";

export default function AuthLayout({ children }) {
  return (
    <div className="grid min-h-screen bg-slate-50 text-slate-900 transition-colors lg:grid-cols-2 dark:bg-[#060b19] dark:text-slate-100">
      {/* Left visual panel */}
      <div className="relative hidden overflow-hidden bg-[#040814] lg:flex lg:flex-col lg:justify-between">
        <Image
          src="/cyber_security.jpg"
          alt="Cybersecurity shield illustration"
          fill
          priority
          sizes="50vw"
          className="object-cover object-[88%_center]"
        />
        {/* Subtle navy vignette so foreground text stays legible */}
        <div className="absolute inset-0 bg-gradient-to-b from-[#060b19]/80 via-[#060b19]/20 to-[#060b19]/90" />
        <div className="absolute inset-y-0 right-0 w-24 bg-gradient-to-l from-[#060b19]/60 to-transparent" />

        {/* Brand mark */}
        <div className="relative z-10 p-8">
          <Link href="/" className="inline-flex items-center gap-2.5">
            <Image
              src="/logo.png"
              alt="BreachPoint logo"
              width={36}
              height={36}
              priority
              className="h-9 w-9 shrink-0 object-contain"
            />
            <span className="text-xl font-semibold tracking-tight text-slate-100">
              Breach<span className="text-cyan-400">Point</span>
            </span>
          </Link>
        </div>
      </div>

      {/* Right form panel */}
      <div className="flex min-h-screen flex-col">
        <div className="flex h-16 items-center px-6 lg:hidden">
          <Link href="/" className="inline-flex items-center gap-2.5">
            <Image
              src="/logo.png"
              alt="BreachPoint logo"
              width={32}
              height={32}
              priority
              className="h-8 w-8 shrink-0 object-contain"
            />
            <span className="text-xl font-semibold tracking-tight text-slate-900 dark:text-slate-100">
              Breach<span className="text-cyan-600 dark:text-cyan-400">Point</span>
            </span>
          </Link>
        </div>

        <div className="flex flex-1 items-center justify-center px-6 py-8 sm:px-10">
          <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-7 shadow-sm sm:p-8 dark:border-slate-800/80 dark:bg-[#0b1326] dark:shadow-[0_20px_60px_-20px_rgba(0,0,0,0.65)]">
            {children}
          </div>
        </div>
      </div>
    </div>
  );
}
