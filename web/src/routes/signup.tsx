import { zodResolver } from "@hookform/resolvers/zod";
import { createFileRoute, Navigate } from "@tanstack/react-router";
import { useForm } from "react-hook-form";
import { ApiFailure, SignedOut, type Schemas } from "@/api/client";
import { useInstance, useMe, useSignUp, useSignUpTerms } from "@/api/queries";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { z } from "@/lib/zod";

/**
 * "Create your workspace" (plan M7; clean-slate spec section 8.4): the sign-in offered a sign-up, and the session holds
 * it. Two names and two separate boxes, unticked, each naming its document's version and linking its page on the
 * website. The shell shows this page while no one is signed in; once the workspace exists the person is signed in and
 * goes on to the first steps.
 */
export const Route = createFileRoute("/signup")({
  component: SignUpPage,
});

/** The hint the two document links point to, outside their boxes' labels so the boxes keep their names. */
const NEW_TAB = "signup-new-tab";

const schema = z.object({
  workspaceName: z.string().trim().min(1, "Enter a name for your workspace.").max(200, "Use at most 200 characters."),
  displayName: z.string().trim().min(1, "Enter your name.").max(200, "Use at most 200 characters."),
  terms: z.boolean().refine((ticked) => ticked, "Accept the beta terms to continue."),
  dpa: z.boolean().refine((ticked) => ticked, "Accept the processing agreement to continue."),
});

type Values = z.infer<typeof schema>;

/** Signed in, as right after the workspace is made, the person goes on to the first steps; nothing more is read. */
function SignUpPage() {
  const me = useMe();
  return me.data ? <Navigate to="/welcome" replace /> : <SignUpBody />;
}

function SignUpBody() {
  const terms = useSignUpTerms();
  if (terms.isPending) {
    return <p className="text-muted-foreground">Loading</p>;
  }
  if (terms.isError) {
    return (
      <Alert variant="destructive">
        <AlertDescription>The sign-up could not be read. Please try again.</AlertDescription>
      </Alert>
    );
  }
  if (terms.data === null) {
    return <Ended />;
  }
  return <SignUpForm terms={terms.data} onVersionsChanged={() => void terms.refetch()} />;
}

function Ended() {
  return (
    <>
      <h1 className="text-2xl font-semibold">Create your workspace</h1>
      <p>This sign-up has ended. Sign in again to start over.</p>
      <div>
        <Button asChild>
          <a href="/oauth2/authorization/oidc">Sign in</a>
        </Button>
      </div>
    </>
  );
}

function SignUpForm({ terms, onVersionsChanged }: { terms: Schemas["SignUpTerms"]; onVersionsChanged: () => void }) {
  const signUp = useSignUp();
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { workspaceName: "", displayName: "", terms: false, dpa: false },
  });

  function submit(values: Values) {
    signUp.mutate(
      {
        workspaceName: values.workspaceName,
        displayName: values.displayName,
        termsVersion: values.terms ? terms.termsVersion : null,
        dpaVersion: values.dpa ? terms.dpaVersion : null,
      },
      {
        onError: (error) => {
          if (error instanceof ApiFailure && error.code === "versions_changed") {
            form.setValue("terms", false);
            form.setValue("dpa", false);
            onVersionsChanged();
          }
        },
      },
    );
  }

  return (
    <>
      <h1 className="text-2xl font-semibold">Create your workspace</h1>
      <p className="text-muted-foreground">
        Your sign-in worked, and this account has no workspace yet. Name your workspace, and accept the beta terms
        and the processing agreement to create it.
      </p>
      <Refusal error={signUp.error} />
      <span id={NEW_TAB} className="sr-only">
        (opens in a new tab)
      </span>
      <Form {...form}>
        <form onSubmit={form.handleSubmit(submit)} className="flex flex-col gap-4" noValidate>
          <FormField
            control={form.control}
            name="workspaceName"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Workspace name</FormLabel>
                <FormControl>
                  <Input autoComplete="organization" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="displayName"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Your name</FormLabel>
                <FormControl>
                  <Input autoComplete="name" {...field} />
                </FormControl>
                <FormMessage />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="terms"
            render={({ field }) => (
              <FormItem className="flex flex-row flex-wrap items-start gap-2">
                <FormControl>
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={field.value}
                    onChange={(event) => field.onChange(event.target.checked)}
                    onBlur={field.onBlur}
                    name={field.name}
                    ref={field.ref}
                  />
                </FormControl>
                <FormLabel className="font-normal">
                  <span>
                    I accept the{" "}
                    <a
                      href={terms.termsUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      aria-describedby={NEW_TAB}
                      className="underline"
                    >
                      beta terms
                    </a>
                    , version {terms.termsVersion}.
                  </span>
                </FormLabel>
                <FormMessage className="basis-full" />
              </FormItem>
            )}
          />
          <FormField
            control={form.control}
            name="dpa"
            render={({ field }) => (
              <FormItem className="flex flex-row flex-wrap items-start gap-2">
                <FormControl>
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={field.value}
                    onChange={(event) => field.onChange(event.target.checked)}
                    onBlur={field.onBlur}
                    name={field.name}
                    ref={field.ref}
                  />
                </FormControl>
                <FormLabel className="font-normal">
                  <span>
                    I accept the{" "}
                    <a
                      href={terms.dpaUrl}
                      target="_blank"
                      rel="noopener noreferrer"
                      aria-describedby={NEW_TAB}
                      className="underline"
                    >
                      processing agreement
                    </a>
                    , version {terms.dpaVersion}, for the personal data my workspace holds.
                  </span>
                </FormLabel>
                <FormMessage className="basis-full" />
              </FormItem>
            )}
          />
          <Button type="submit" className="self-start" disabled={signUp.isPending}>
            Create your workspace
          </Button>
        </form>
      </Form>
    </>
  );
}

/** The beta-full text (plan M9b, ruling M9b-5): the operator's contact is text inside a `mailto:` link. */
function BetaFull() {
  const { operatorContact } = useInstance();
  if (operatorContact === null || operatorContact === "") {
    return <>The beta is full for now. Ask the person who runs this server when there will be room.</>;
  }
  return (
    <>
      The beta is full for now. Write to{" "}
      <a href={`mailto:${operatorContact}`} className="underline">
        {operatorContact}
      </a>{" "}
      to hear when there is room.
    </>
  );
}

/** What the server's refusal means for the person, in fixed text. */
function Refusal({ error }: { error: Error | null }) {
  if (error === null) {
    return null;
  }
  if (error instanceof SignedOut) {
    return (
      <Alert>
        <AlertDescription>
          This sign-up has ended. <a href="/oauth2/authorization/oidc" className="underline">Sign in</a> again to start
          over.
        </AlertDescription>
      </Alert>
    );
  }
  if (error instanceof ApiFailure && error.code === "beta_full") {
    return (
      <Alert>
        <AlertDescription>
          <BetaFull />
        </AlertDescription>
      </Alert>
    );
  }
  if (error instanceof ApiFailure && error.code === "sign_in_again") {
    return (
      <Alert>
        <AlertDescription>
          <a href="/oauth2/authorization/oidc" className="underline">Sign in</a> again to continue.
        </AlertDescription>
      </Alert>
    );
  }
  if (error instanceof ApiFailure && error.code === "versions_changed") {
    return (
      <Alert>
        <AlertDescription>
          The documents changed while this page was open. Read them again, then accept them.
        </AlertDescription>
      </Alert>
    );
  }
  if (error instanceof ApiFailure && error.status === 400) {
    return (
      <Alert variant="destructive">
        <AlertDescription>Check both names: 1 to 200 characters each, without control characters.</AlertDescription>
      </Alert>
    );
  }
  return (
    <Alert variant="destructive">
      <AlertDescription>The workspace could not be created. Please try again.</AlertDescription>
    </Alert>
  );
}
