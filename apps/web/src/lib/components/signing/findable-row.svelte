<script lang="ts" module>
  /** The row's words, as approved. A change goes back to product sign-off. */
  export const FINDABLE_COPY = {
    title: "Make your TinyCloud findable",
    body: "Publishes, for anyone to see, that node.tinycloud.xyz holds your account, so apps can find it. Only if you have none yet. It can't name any other node.",
  } as const;
</script>

<script lang="ts">
  /**
   * The optional "findable" row on the sign approval: one native checkbox, ticked by default, shown only when the API
   * offered it for this request. The tick travels with Approve and is confirmed by that same Approve tap (its passkey, where the account asks for one).
   */
  interface Props {
    checked: boolean;
    disabled?: boolean;
    onChange: (checked: boolean) => void;
  }

  const { checked, disabled = false, onChange }: Props = $props();
</script>

<label class="findable-row" data-testid="findable-row">
  <input
    type="checkbox"
    class="findable-box"
    data-testid="findable-checkbox"
    {checked}
    {disabled}
    onchange={(event) => onChange(event.currentTarget.checked)}
  />
  <span class="findable-text">
    <span class="findable-title">{FINDABLE_COPY.title}</span>
    <span class="findable-body">{FINDABLE_COPY.body}</span>
  </span>
</label>

<style>
  .findable-row {
    display: flex;
    align-items: flex-start;
    gap: 10px;
    min-height: 40px;
    padding: 10px 12px;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    background: #f8fafc;
    color: #0f172a;
    cursor: pointer;
    overflow-wrap: anywhere;
  }
  .findable-box {
    flex: none;
    width: 20px;
    height: 20px;
    margin: 0;
    accent-color: #1d4ed8;
  }
  .findable-text {
    display: flex;
    flex-direction: column;
    gap: 2px;
  }
  .findable-title {
    font-size: 14px;
    font-weight: 600;
  }
  .findable-body {
    font-size: 12px;
    line-height: 1.45;
    color: #475569;
  }
</style>
