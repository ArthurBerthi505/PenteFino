const COLORS: Record<string, string> = {
  A: "bg-[#1a7f37]",
  B: "bg-[#4d7c0f]",
  C: "bg-[#8a5c00]",
  D: "bg-[#bc4c00]",
  F: "bg-[#b42318]",
};

export function GradeBadge({ grade, size = "small" }: { grade: string; size?: "small" | "large" }) {
  const dimensions = size === "large" ? "size-20 text-4xl" : "size-10 text-lg";
  return (
    <span
      role="img"
      aria-label={`Nota ${grade}`}
      className={`${dimensions} ${COLORS[grade] ?? "bg-neutral-600"} inline-flex shrink-0 items-center justify-center rounded-full font-bold text-white`}
    >
      {grade}
    </span>
  );
}
