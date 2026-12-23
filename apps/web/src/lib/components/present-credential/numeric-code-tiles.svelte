<script lang="ts">
  // Strictly numeric 8-digit verification code drawn as two groups of four tiles, modeled on OpenKey's
  // code-tiles.svelte visual language. One real text input sits over the tiles so typing, pasting
  // (stripping prefixes, spaces, and hyphens), and SMS/email one-time-code autofill work natively.
  interface Props {
    value: string;
    disabled?: boolean;
    hasError?: boolean;
    label?: string;
    describedby?: string;
    testid?: string;
    onchange?: (digits: string) => void;
  }

  let {
    value,
    disabled = false,
    hasError = false,
    label = '8-digit verification code',
    describedby,
    testid = 'present-code',
    onchange,
  }: Props = $props();

  let focused = $state(false);
  const digits = $derived(value.replace(/\D/g, '').slice(0, 8));
  const groups = [[0, 1, 2, 3], [4, 5, 6, 7]];

  function activeIndex(): number {
    return Math.min(digits.length, 7);
  }

  function tileClass(index: number): string {
    if (disabled) {
      return 'border-surface-300 bg-surface-100 text-surface-400';
    }
    const isActive = focused && index === activeIndex();
    if (hasError) {
      return isActive
        ? 'border-[#c75b50] bg-[var(--color-red-wash)] text-[#9f2424] shadow-[0_0_0_3px_rgba(159,36,36,0.12)]'
        : 'border-[#e08b82] bg-[var(--color-red-wash)] text-[#9f2424]';
    }
    if (isActive) {
      return 'border-surface-950 bg-white text-surface-950 shadow-[0_0_0_3px_rgba(10,10,10,0.08)]';
    }
    if (digits[index]) {
      return 'border-surface-500 bg-white text-surface-950';
    }
    return 'border-surface-400 bg-white text-surface-400';
  }

  function handleInput(event: Event & { currentTarget: HTMLInputElement }) {
    const next = event.currentTarget.value.replace(/\D/g, '').slice(0, 8);
    event.currentTarget.value = next;
    onchange?.(next);
  }

  function handlePaste(event: ClipboardEvent & { currentTarget: HTMLInputElement }) {
    const pasted = event.clipboardData?.getData('text') ?? '';
    const next = pasted.replace(/\D/g, '').slice(0, 8);
    event.preventDefault();
    if (!next) return;
    event.currentTarget.value = next;
    onchange?.(next);
  }

  function moveCaretToEnd(event: Event & { currentTarget: HTMLInputElement }) {
    const input = event.currentTarget;
    const end = input.value.length;
    try {
      input.setSelectionRange(end, end);
    } catch {
      // Ignore selection errors on unsupported browsers.
    }
  }
</script>

<div class="relative mx-auto w-fit max-w-full">
  <div class="flex items-center justify-center gap-[5px]" aria-hidden="true">
    {#each groups as group, half (half)}
      {#if half === 1}
        <i class="mx-1 h-0.5 w-2 flex-none rounded-full bg-surface-300"></i>
      {/if}
      {#each group as index (index)}
        <span
          class="grid h-[46px] w-[34px] flex-none place-items-center rounded-[10px] border font-mono text-[20px] font-semibold tabular-nums transition-[border-color,background-color,box-shadow] duration-150 min-[400px]:h-[48px] min-[400px]:w-[36px] {tileClass(index)}"
        >
          {#if digits[index]}
            {digits[index]}
          {:else if focused && !disabled && index === activeIndex()}
            <span class="pc-caret h-5 w-[1.5px] rounded-full bg-surface-950" aria-hidden="true"></span>
          {/if}
        </span>
      {/each}
    {/each}
  </div>
  <input
    class="absolute inset-0 h-full w-full cursor-text rounded-[10px] border-0 bg-transparent p-0 text-[16px] text-transparent caret-transparent opacity-0 outline-none disabled:cursor-not-allowed"
    type="text"
    inputmode="numeric"
    autocomplete="one-time-code"
    spellcheck="false"
    aria-label={label}
    aria-describedby={describedby}
    aria-invalid={hasError ? 'true' : undefined}
    value={digits}
    {disabled}
    data-testid={testid}
    oninput={handleInput}
    onpaste={handlePaste}
    onfocus={(e) => { focused = true; moveCaretToEnd(e); }}
    onclick={moveCaretToEnd}
    onblur={() => { focused = false; }}
  />
</div>

<style>
  @keyframes pc-caret-blink {
    0%, 49% {
      opacity: 1;
    }
    50%, 100% {
      opacity: 0;
    }
  }

  .pc-caret {
    animation: pc-caret-blink 1s step-end infinite;
  }

  @media (prefers-reduced-motion: reduce) {
    .pc-caret {
      animation: none;
    }
  }
</style>
