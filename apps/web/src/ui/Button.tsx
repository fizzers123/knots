import { forwardRef, type ButtonHTMLAttributes } from "react";

import { bevelButton } from "../styles/classes";
import styles from "./Button.module.css";

export type ButtonVariant = "default" | "primary";
export type ButtonSize = "normal" | "small";

export function buttonClassName(
  variant: ButtonVariant = "default",
  size: ButtonSize = "normal",
  extra?: string,
): string {
  return [bevelButton, styles.button, styles[variant], styles[size], extra]
    .filter(Boolean)
    .join(" ");
}

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;
  size?: ButtonSize;
  /** A toggle (a quick view, a filter): aria-pressed, shown pressed in. */
  pressed?: boolean;
}

/**
 * A raised Workstation button: it presses in on click (80 ms, off with reduced motion) and
 * stays in while `pressed`; `primary` is the KNOTS green. `buttonClassName` gives a link
 * the same look ("Open Approvals" as a raised link).
 */
export const Button = forwardRef<HTMLButtonElement, ButtonProps>(function Button(
  { variant = "default", size = "normal", pressed, className, type = "button", ...rest },
  ref,
) {
  return (
    <button
      ref={ref}
      type={type}
      aria-pressed={pressed}
      className={buttonClassName(variant, size, className)}
      {...rest}
    />
  );
});
