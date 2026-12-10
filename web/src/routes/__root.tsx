import type { QueryClient } from "@tanstack/react-query";
import { createRootRouteWithContext, Link, Outlet, useRouterState } from "@tanstack/react-router";
import type { ReactNode } from "react";
import type { Schemas } from "@/api/client";
import { useInstance, useMe, useSignOut } from "@/api/queries";
import { DemoBanner } from "@/components/DemoBanner";
import { SiteFooter } from "@/components/SiteFooter";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";

export type RouterContext = { queryClient: QueryClient };

/** Where the server sends the browser after a refused or failed sign-in (ruling 8). Any other value is ignored. */
export type ShellSearch = { signin?: "not-invited" | "failed" };

/**
 * The shell: it asks who is signed in, then shows "signed out" (with the outcome of a refused sign-in), or the
 * pages under a header with the tenant, the person and "Sign out" (ruling 19). Both end with the footer's links to
 * the legal pages (plan C5B2, ruling 12). On a demo, one strip above all of it says so (plan M9c, ruling M9c-10).
 */
export const Route = createRootRouteWithContext<RouterContext>()({
  validateSearch: (search: Record<string, unknown>): ShellSearch =>
    search.signin === "not-invited" || search.signin === "failed" ? { signin: search.signin } : {},
  component: Shell,
});

function Shell() {
  return (
    <>
      <DemoBanner />
      <ShellPages />
    </>
  );
}

function ShellPages() {
  const me = useMe();
  const { signin } = Route.useSearch();
  const path = useRouterState({ select: (state) => state.location.pathname });
  if (me.isPending) {
    return (
      <Page>
        <p className="text-muted-foreground">Loading</p>
      </Page>
    );
  }
  if (me.isError) {
    return (
      <Page>
        <Alert variant="destructive">
          <AlertDescription>Witnyx could not be reached. Please try again later.</AlertDescription>
        </Alert>
        <Button variant="outline" className="self-start" onClick={() => void me.refetch()}>
          Try again
        </Button>
      </Page>
    );
  }
  if (me.data === null) {
    return path === "/signup" ? <SignUpShell /> : <SignedOutPage signin={signin} />;
  }
  return <SignedInPage me={me.data} />;
}

/** The not-invited text (plan M9b, ruling M9b-5): the operator's contact is text inside a `mailto:` link. */
function NotInvited() {
  const { operatorContact } = useInstance();
  if (operatorContact === null || operatorContact === "") {
    return (
      <>
        This account is not invited. Sign-in is by invitation: ask the person who runs this server to invite the
        email address you sign in with.
      </>
    );
  }
  return (
    <>
      This account is not invited. Sign-in is by invitation: write to{" "}
      <a href={`mailto:${operatorContact}`} className="underline">
        {operatorContact}
      </a>{" "}
      to be invited with the email address you sign in with.
    </>
  );
}

function SignedOutPage({ signin }: ShellSearch) {
  return (
    <>
      <Page>
        <h1 className="text-2xl font-semibold">Sign in to Witnyx</h1>
        <p className="text-muted-foreground">
          Witnyx keeps an evidence record of what you had in production, what was known and when you acted.
        </p>
        {signin === "not-invited" && (
          <Alert>
            <AlertDescription>
              <NotInvited />
            </AlertDescription>
          </Alert>
        )}
        {signin === "failed" && (
          <Alert variant="destructive">
            <AlertDescription>The sign-in did not complete. Please try again.</AlertDescription>
          </Alert>
        )}
        <div>
          <Button asChild>
            <a href="/oauth2/authorization/oidc">Sign in</a>
          </Button>
        </div>
      </Page>
      <SiteFooter />
    </>
  );
}

/** The sign-up page while no one is signed in (plan M7): the route's own page, then the footer. */
function SignUpShell() {
  return (
    <>
      <Page>
        <Outlet />
      </Page>
      <SiteFooter />
    </>
  );
}

function SignedInPage({ me }: { me: Schemas["MeView"] }) {
  const signOut = useSignOut();
  return (
    <div className="min-h-screen">
      <header className="border-b">
        <div className="mx-auto flex max-w-5xl flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
          <Link to="/" className="font-semibold">
            Witnyx
          </Link>
          <span className="text-muted-foreground">{me.tenant.name}</span>
          <span className="ml-auto">{me.displayName}</span>
          <Button variant="outline" size="sm" disabled={signOut.isPending} onClick={() => signOut.mutate()}>
            Sign out
          </Button>
        </div>
        {signOut.isError && (
          <div className="mx-auto max-w-5xl px-4 pb-3">
            <Alert variant="destructive">
              <AlertDescription>Signing out did not complete. Please try again.</AlertDescription>
            </Alert>
          </div>
        )}
      </header>
      <main className="mx-auto max-w-5xl px-4 py-6">
        <Outlet />
      </main>
      <SiteFooter />
    </div>
  );
}

function Page({ children }: { children: ReactNode }) {
  return <main className="mx-auto flex max-w-xl flex-col gap-4 px-4 py-16">{children}</main>;
}
