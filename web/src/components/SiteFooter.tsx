import { useInstance } from "@/api/queries";

/** The legal pages, as the server's addresses for them: each redirects to its page on the website (ruling 12). */
const legalPages = [
  { href: "/legal/privacy", name: "Privacy notice" },
  { href: "/legal/processing-agreement", name: "Processing agreement" },
  { href: "/legal/sub-processors", name: "Sub-processors" },
] as const;

/**
 * The footer of the signed-out page and of every signed-in page: links to the service's legal pages. They are plain
 * links, not router links, so the browser asks the server, which sends it on to the website, or answers 404 while no
 * website address is set (amendment A12). The web app itself never fetches the website: the content security
 * policy's connect-src stays 'self'. The links show only when the server says the legal pages exist (plan M9b, ruling
 * M9b-5): until it answers, or if it fails, there is no footer.
 */
export function SiteFooter() {
  const { legalPages: exist } = useInstance();
  if (!exist) {
    return null;
  }
  return (
    <footer className="border-t">
      <nav
        aria-label="Legal pages"
        className="mx-auto flex max-w-5xl flex-wrap gap-x-4 gap-y-2 px-4 py-4 text-sm text-muted-foreground"
      >
        {legalPages.map((page) => (
          <a key={page.href} href={page.href} className="underline">
            {page.name}
          </a>
        ))}
      </nav>
    </footer>
  );
}
