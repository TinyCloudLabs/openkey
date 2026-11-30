// Browser proof for Contacts `?demo` (in-memory store + fake key client): add a contact, edit Me, import a
// .vcf, search by city, export. Invented people only.
import { chromium } from "playwright";
import { writeFileSync, mkdirSync } from "node:fs";

const SHOT = "/var/tmp/openkey-e10666d7/shots";
mkdirSync(SHOT, { recursive: true });

const vcf = [
  "BEGIN:VCARD", "VERSION:3.0",
  "UID:nia-york-1",
  "FN:Nia York",
  "ORG:Gotham Press",
  "EMAIL:nia@gotham.example.test",
  "ADR;TYPE=WORK:;;9 Ledger Lane;New York;NY;10001;US",
  "TEL:+1 555 010 0101",
  "END:VCARD",
  "BEGIN:VCARD", "VERSION:3.0",
  "UID:liam-town-2",
  "FN:Liam Town",
  "EMAIL:liam@town.example.test",
  "ADR:;;4 Quiet Way;London;;E1 7QR;UK",
  "END:VCARD",
].join("\r\n");
writeFileSync("/tmp/invented-people.vcf", vcf);

const browser = await chromium.launch({ args: ["--no-sandbox"] });
const page = await browser.newPage();
const errors = [];
page.on("pageerror", (err) => errors.push(String(err)));

await page.goto("http://127.0.0.1:4176/?demo", { waitUntil: "networkidle" });
await page.screenshot({ path: `${SHOT}/01-list.png` });
console.log("list:", await page.locator("body").innerText().then((t) => t.includes("No contacts yet") ? "empty state shown" : "unexpected"));

// Add a contact by hand.
await page.getByLabel("Add contact").click();
await page.getByLabel("First name", { exact: false }).fill("Petra");
await page.getByLabel("Last name", { exact: false }).fill("Vale");
await page.getByRole("button", { name: "Save", exact: true }).click();
await page.waitForTimeout(400);
await page.screenshot({ path: `${SHOT}/02-detail.png` });
console.log("detail:", await page.locator(".contact-name").first().innerText());

// Me card.
await page.getByRole("button", { name: "Me", exact: true }).click();
await page.getByRole("button", { name: "Add your details" }).click();
await page.getByLabel("First name", { exact: false }).fill("Avery");
await page.getByLabel("Last name", { exact: false }).fill("Stone");
await page.getByRole("button", { name: "Save", exact: true }).click();
await page.waitForTimeout(400);
await page.screenshot({ path: `${SHOT}/03-me.png` });
console.log("me:", await page.locator(".contact-name").first().innerText());

// Import the .vcf.
await page.getByRole("button", { name: "Contacts", exact: true }).click();
await page.setInputFiles('input[type="file"]', "/tmp/invented-people.vcf");
await page.waitForTimeout(300);
await page.screenshot({ path: `${SHOT}/04-import.png` });
await page.getByRole("button", { name: /Save \d+ new/ }).click();
await page.waitForTimeout(600);
await page.screenshot({ path: `${SHOT}/05-after-import.png` });
const names = await page.locator(".contact-name.small").allInnerTexts();
console.log("list after import:", names);

// Search by city ("nyc" → New York), then a miss.
await page.locator('input[type="search"]').fill("nyc");
await page.waitForTimeout(200);
await page.screenshot({ path: `${SHOT}/06-search-nyc.png` });
console.log("search nyc:", await page.locator(".contact-name.small").allInnerTexts());
await page.locator('input[type="search"]').fill("zzz-nothing");
await page.waitForTimeout(200);
console.log("search miss:", (await page.locator("body").innerText()).includes("No match") ? "no-match state shown" : "unexpected");

// Export all → download.
await page.locator('input[type="search"]').fill("");
const [download] = await Promise.all([
  page.waitForEvent("download"),
  page.getByRole("button", { name: "Export all" }).click(),
]);
const path = await download.path();
const text = (await import("node:fs")).readFileSync(path, "utf8");
console.log("export:", text.split("FN:").length - 1, "cards;", /FN:Petra Vale/.test(text) && /FN:Nia York/.test(text) ? "names present" : "MISSING");

console.log("page errors:", errors.length ? errors : "none");
await browser.close();
