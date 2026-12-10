import { zodResolver } from "@hookform/resolvers/zod";
import { useForm } from "react-hook-form";
import { ApiFailure } from "@/api/client";
import { useAddService } from "@/api/queries";
import { Button } from "@/components/ui/button";
import { Form, FormControl, FormDescription, FormField, FormItem, FormLabel, FormMessage } from "@/components/ui/form";
import { Input } from "@/components/ui/input";
import { z } from "@/lib/zod";

/** The server's name rule (NewService): lowercase letters, digits and hyphens, 1 to 63 characters. */
const NAME_PATTERN = /^[a-z0-9][a-z0-9-]{0,62}$/;

const schema = z.object({
  name: z
    .string()
    .min(1, "Enter a service name.")
    .regex(NAME_PATTERN, "Use lowercase letters, digits and hyphens, starting with a letter or digit, up to 63 characters."),
});

type Values = z.infer<typeof schema>;

/** "Add a service": the name is checked here and again by the server; its refusals show next to the field. */
export function ServicesAddForm() {
  const add = useAddService();
  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: { name: "" } });

  function submit(values: Values) {
    add.mutate(values, {
      onSuccess: () => form.reset(),
      onError: (error) => {
        let message = "The service could not be added. Please try again.";
        if (error instanceof ApiFailure && error.code === "name_taken") {
          message = "A service with this name already exists.";
        } else if (error instanceof ApiFailure && error.code === "limit_reached") {
          // the server's own sentence names the limit and its number
          message = error.message;
        } else if (error instanceof ApiFailure && error.status === 400) {
          message = "This name is not valid.";
        }
        form.setError("name", { type: "server", message });
      },
    });
  }

  return (
    <section className="flex flex-col gap-3">
      <h2 className="text-lg font-semibold">Add a service</h2>
      <Form {...form}>
        <form onSubmit={form.handleSubmit(submit)} className="flex max-w-md flex-col gap-3" noValidate>
          <FormField
            control={form.control}
            name="name"
            render={({ field }) => (
              <FormItem>
                <FormLabel>Service name</FormLabel>
                <FormControl>
                  <Input autoComplete="off" {...field} />
                </FormControl>
                <FormDescription>Lowercase letters, digits and hyphens.</FormDescription>
                <FormMessage />
              </FormItem>
            )}
          />
          <Button type="submit" className="self-start" disabled={add.isPending}>
            Add service
          </Button>
        </form>
      </Form>
    </section>
  );
}
