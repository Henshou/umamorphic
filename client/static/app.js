"use strict";

const userIdInput = document.querySelector("#user-id");
const notice = document.querySelector("#notice");
const warning = document.querySelector("#negative-warning");
let catalogData = null;

function showNotice(message, isError = false) {
  notice.textContent = message;
  notice.classList.toggle("error", isError);
  notice.hidden = false;
}

function hideNotice() {
  notice.hidden = true;
}

async function request(path, options = {}) {
  const response = await fetch(path, options);
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    try {
      const body = await response.json();
      if (body.detail) message = body.detail;
    } catch (_error) {
      // Keep the generic HTTP status when the response is not JSON.
    }
    throw new Error(message);
  }
  return response;
}

async function requestJson(path, method = "GET", data = undefined) {
  const options = { method, headers: {} };
  if (data !== undefined) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(data);
  }
  return (await request(path, options)).json();
}

function metric(title, result) {
  const wrapper = document.createElement("div");
  wrapper.className = "metric";
  const heading = document.createElement("strong");
  heading.textContent = title;
  const value = document.createElement("div");
  value.className = "value";
  value.textContent = Number(result.rounded).toLocaleString(undefined, {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
  const raw = document.createElement("div");
  raw.className = "raw";
  raw.textContent = `Raw decrypted float: ${Number(result.raw).toPrecision(12)}`;
  const ciphertext = document.createElement("code");
  ciphertext.textContent = `Ciphertext: ${result.ciphertext_preview}…`;
  wrapper.append(heading, value, raw, ciphertext);
  return wrapper;
}

function renderScalarResult(target, data, fields = ["balance"]) {
  const container = document.querySelector(target);
  container.replaceChildren();
  for (const field of fields) {
    if (data[field]) container.append(metric(field, data[field]));
  }
  if (data.balance) warning.hidden = !(data.balance.raw < 0);
}

function userId() {
  const value = userIdInput.value.trim();
  if (!value) throw new Error("Enter a user ID first.");
  return value;
}

function selectedFileBase64(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",")[1]);
    reader.onerror = () =>
      reject(new Error("Could not read the selected key archive."));
    reader.readAsDataURL(file);
  });
}

function renderAccounts(accounts) {
  const accountList = document.querySelector("#account-list");
  accountList.replaceChildren();
  if (accounts.length === 0) {
    const empty = document.createElement("span");
    empty.className = "muted";
    empty.textContent = "No accounts available.";
    accountList.append(empty);
    return;
  }

  for (const account of accounts) {
    const button = document.createElement("button");
    button.type = "button";
    button.className = "account-option";
    const name = document.createElement("strong");
    name.textContent = account.label;
    const details = document.createElement("span");
    details.textContent = `${account.user_id} · ${account.profile || "Default profile"} · ${account.local_keys ? "Local keys available" : "Ready to activate"}`;
    button.append(name, details);
    button.addEventListener("click", () => {
      userIdInput.value = account.user_id;
      if (account.profile) {
        document.querySelector("#profile").value = account.profile;
      }
      document.querySelector("#key-mode").value = account.local_keys
        ? "import"
        : "generate";
    });
    accountList.append(button);
  }
}

async function loadCatalog() {
  const [loadedCatalog, profileResponse, accountResponse] = await Promise.all([
    requestJson("/catalog"),
    requestJson("/profiles"),
    requestJson("/accounts"),
  ]);
  catalogData = loadedCatalog;
  const profileSelect = document.querySelector("#profile");
  for (const profile of profileResponse.profiles) {
    if ([...profileSelect.options].some((option) => option.value === profile)) continue;
    const option = document.createElement("option");
    option.value = profile;
    option.textContent = profile.replace("_", " ");
    profileSelect.append(option);
  }
  if (!profileSelect.value) {
    profileSelect.value = profileResponse.profiles.includes("profile_A")
      ? "profile_A"
      : profileResponse.profiles[0] || "";
  }
  renderAccounts(accountResponse.accounts);

  const productSelect = document.querySelector("#product-id");
  const discountSelect = document.querySelector("#discount-code");
  const productRules = [];
  for (const product of catalogData.products) {
    const option = document.createElement("option");
    option.value = String(product.product_id);
    option.textContent = `${product.name} — ${Number(product.price).toLocaleString()}`;
    productSelect.append(option);
    productRules.push(
      `${product.product_id}: ${product.name} (${Number(product.price).toLocaleString()})`,
    );
  }
  const discountRules = [];
  for (const discount of catalogData.discounts) {
    const option = document.createElement("option");
    option.value = discount.discount_code;
    option.textContent = `${discount.discount_code} — ${Number(discount.percent) * 100}% + ${Number(discount.fixed).toLocaleString()} fixed`;
    discountSelect.append(option);
    discountRules.push(
      `${discount.discount_code}: ${Number(discount.percent) * 100}% + ${Number(discount.fixed).toLocaleString()} fixed`,
    );
  }
  const rules = document.querySelector("#catalog-rules");
  rules.replaceChildren();
  for (const text of [...productRules, ...discountRules]) {
    const line = document.createElement("span");
    line.textContent = text;
    rules.append(line);
  }
}

async function activate(event) {
  event.preventDefault();
  hideNotice();
  const mode = document.querySelector("#key-mode").value;
  const profileSelect = document.querySelector("#profile");
  const selectedProfile = profileSelect.value || "profile_A";
  const response = await requestJson("/activate", "POST", {
    user_id: userId(),
    profile: selectedProfile,
    key_mode: mode,
    initial_balance: 0,
  });
  renderScalarResult("#account-result", response);
  await refreshAccounts();
  showNotice(`Account ${response.user_id} activated with ${response.profile}.`);
}

async function refreshAccounts() {
  const { accounts } = await requestJson("/accounts");
  renderAccounts(accounts);
}

async function checkBalance() {
  hideNotice();
  const response = await requestJson(
    `/balance/${encodeURIComponent(userId())}`,
  );
  renderScalarResult("#account-result", response);
}

async function topup(event) {
  event.preventDefault();
  hideNotice();
  const response = await requestJson("/topup", "POST", {
    user_id: userId(),
    amount: Number(document.querySelector("#topup-amount").value),
  });
  renderScalarResult("#topup-result", response, ["amount", "balance"]);
  warning.hidden = !(response.balance.raw < 0);
}

async function checkout(event) {
  event.preventDefault();
  hideNotice();
  const response = await requestJson("/checkout", "POST", {
    user_id: userId(),
    product_id: Number(document.querySelector("#product-id").value),
    quantity: Number(document.querySelector("#quantity").value),
    discount_code: document.querySelector("#discount-code").value,
  });
  const result = document.querySelector("#checkout-result");
  result.replaceChildren(
    metric("Quantity", response.quantity),
    metric("Bill", response.bill),
    metric("Balance", response.balance),
  );
  const metadata = document.createElement("div");
  metadata.className = "metric";
  const title = document.createElement("strong");
  title.textContent = "Encrypted metadata [product, quantity, discount]";
  const ids = document.createElement("div");
  ids.className = "value";
  ids.textContent = response.metadata.rounded.join(", ");
  const raw = document.createElement("div");
  raw.className = "raw";
  raw.textContent = `Raw decrypted floats: ${response.metadata.raw.map((value) => Number(value).toPrecision(8)).join(", ")} · reliable: ${response.metadata.reliable.join(", ")}`;
  const preview = document.createElement("code");
  preview.textContent = `Ciphertext: ${response.metadata.ciphertext_preview}…`;
  metadata.append(title, ids, raw, preview);
  result.append(metadata);
  warning.hidden = !(response.balance.raw < 0);
  await loadHistory();
  showNotice(
    `Transaction ${response.tx_id} completed for ${response.product}.`,
  );
}

async function loadHistory() {
  const rows = document.querySelector("#history-rows");
  const response = await requestJson(
    `/history/${encodeURIComponent(userId())}`,
  );
  rows.replaceChildren();
  if (response.transactions.length === 0) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 6;
    cell.className = "empty";
    cell.textContent = "No transactions yet.";
    row.append(cell);
    rows.append(row);
    return;
  }
  for (const transaction of response.transactions) {
    const row = document.createElement("tr");
    const cells = [
      transaction.tx_id,
      transaction.product,
      transaction.quantity ?? "Unreliable",
      transaction.discount_code,
      `${Number(transaction.bill.rounded).toLocaleString(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 })} (raw ${Number(transaction.bill.raw).toPrecision(8)})`,
    ];
    for (const value of cells) {
      const cell = document.createElement("td");
      cell.textContent = String(value);
      row.append(cell);
    }
    const ciphertextCell = document.createElement("td");
    const ciphertext = document.createElement("code");
    ciphertext.textContent = `${transaction.metadata_ciphertext_preview}…`;
    ciphertextCell.append(ciphertext);
    row.append(ciphertextCell);
    rows.append(row);
  }
}

async function importKeys() {
  const file = document.querySelector("#key-file").files[0];
  if (!file) throw new Error("Choose a key archive first.");
  const response = await requestJson("/keys/import", "POST", {
    user_id: userId(),
    archive_b64: await selectedFileBase64(file),
  });
  document.querySelector("#profile").value = response.profile;
  document.querySelector("#key-mode").value = "import";
  await refreshAccounts();
  showNotice(
    `Keys imported locally for ${response.user_id} (${response.profile}).`,
  );
}

async function exportKeys() {
  const response = await request(
    `/keys/export/${encodeURIComponent(userId())}`,
    { method: "POST" },
  );
  const blob = await response.blob();
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = `${userId()}-keys.zip`;
  link.click();
  URL.revokeObjectURL(link.href);
  showNotice(
    "Private key archive downloaded. Keep it secure and never commit it.",
  );
}

function withErrors(handler) {
  return async (event) => {
    try {
      await handler(event);
    } catch (error) {
      showNotice(error.message || "The request failed.", true);
    }
  };
}

document
  .querySelector("#activate-form")
  .addEventListener("submit", withErrors(activate));
document
  .querySelector("#check-balance")
  .addEventListener("click", withErrors(checkBalance));
document
  .querySelector("#topup-form")
  .addEventListener("submit", withErrors(topup));
document
  .querySelector("#checkout-form")
  .addEventListener("submit", withErrors(checkout));
document
  .querySelector("#load-history")
  .addEventListener("click", withErrors(loadHistory));
document
  .querySelector("#import-keys")
  .addEventListener("click", withErrors(importKeys));
document
  .querySelector("#export-keys")
  .addEventListener("click", withErrors(exportKeys));
loadCatalog().catch((error) => showNotice(error.message, true));
