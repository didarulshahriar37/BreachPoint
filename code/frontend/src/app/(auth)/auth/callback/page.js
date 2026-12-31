"use client";

import { useEffect, useRef } from "react";
import { useRouter } from "next/navigation";
import { toast } from "react-toastify";
import { Loader2 } from "lucide-react";
import { useAuth } from "@/context/AuthContext";

export default function AuthCallbackPage() {
  const router = useRouter();
  const { completeOAuthLogin } = useAuth();
  const handledRef = useRef(false);

  useEffect(() => {
    if (handledRef.current) {
      return;
    }
    handledRef.current = true;

    async function handleCallback() {
      const hash = window.location.hash.replace(/^#/, "");
      const params = new URLSearchParams(hash);
      const accessToken = params.get("access_token");

      if (!accessToken) {
        toast.error("Google sign-in failed: missing access token.");
        router.replace("/login");
        return;
      }

      try {
        await completeOAuthLogin(accessToken);
        toast.success("Signed in with Google successfully!");
        router.replace("/");
      } catch (err) {
        toast.error(err?.message || "Failed to complete Google sign-in.");
        router.replace("/login");
      }
    }

    handleCallback();
  }, [completeOAuthLogin, router]);

  return (
    <div className="flex min-h-screen flex-col items-center justify-center gap-3 bg-[#060b19] text-slate-300">
      <Loader2 className="h-6 w-6 animate-spin text-cyan-400" />
      <p className="text-sm">Completing Google sign-in...</p>
    </div>
  );
}
