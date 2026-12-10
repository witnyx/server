import { clsx, type ClassValue } from "clsx";
import { twMerge } from "tailwind-merge";

/**
 * Joins class names for the shadcn/ui components, the later Tailwind class winning a conflict. The classic
 * shadcn helper, written here rather than taken from the npm package "cn" (the controller's ruling on Task 6).
 */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
