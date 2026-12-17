/* Backend AI provider switching (ADR 0004).
 * Progressive enhancement only: without this script the server still
 * rejects a stale carried-over policy through the ai_policy_provider
 * identity contract. On provider change this script selects the new
 * provider's default model, resets the data-policy select to
 * unacknowledged, rebinds the policy identity to the new provider,
 * shows the provider-correct guidance and clears the Anthropic-only
 * workspace field. Password inputs stay empty and are never touched. */
(function () {
  "use strict";

  function onReady(fn) {
    if (document.readyState !== "loading") {
      fn();
    } else {
      document.addEventListener("DOMContentLoaded", fn);
    }
  }

  function optionFor(select, id) {
    if (!select || !id) return null;
    // Provider/model IDs are allowlisted [a-z0-9-.] server-side.
    return select.querySelector('option[value="' + id + '"]');
  }

  onReady(function () {
    var provider = document.getElementById("f-ai-provider");
    var model = document.getElementById("f-ai-model");
    var policy = document.getElementById("f-ai-policy");
    var identity = document.getElementById("f-ai-policy-provider");
    var guide = document.getElementById("ai-provider-guide");
    var workspace = document.getElementById("f-ai-workspace");
    if (!provider || !model || !policy) return;

    function sync() {
      var id = provider.value;
      var opt = optionFor(provider, id);
      var def = opt ? opt.getAttribute("data-default-model") || "" : "";
      if (def) {
        model.value = def;
      }
      // Never carry the previous provider's acknowledgment: the
      // operator re-selects the policy deliberately for the new
      // provider (or ticks the explicit confirmation without JS).
      policy.value = "";
      if (identity) {
        identity.value = id;
      }
      if (guide && opt) {
        guide.textContent = opt.getAttribute("data-guidance") || "";
      }
      if (workspace && id !== "anthropic") {
        workspace.value = "";
      }
    }

    provider.addEventListener("change", sync);
    wireModelLoading(model, workspace);
    // Bind the initial identity without altering saved values.
    if (identity && !identity.value) {
      identity.value = provider.value;
    }
    var current = optionFor(provider, provider.value);
    if (guide && current) {
      guide.textContent = current.getAttribute("data-guidance") || "";
    }
  });

  /* Server-side model listing (ADR 0004 update 2026-12-17). Each
   * provider key block offers a "Load models" button: the typed key
   * (or, when the field is empty, the saved key) is sent to the
   * session/CSRF-protected listing endpoint for exactly one read-only
   * provider call, and the provider's option group is rebuilt from
   * the approved answer. Without JS the static catalog still saves.
   * Password inputs are read, never written; keys never reach the DOM
   * beyond the request body. */
  function wireModelLoading(model, workspace) {
    var buttons = document.querySelectorAll("[data-models-load]");
    if (!buttons.length || !model || !window.LogcarveCSRF) return;
    Array.prototype.forEach.call(buttons, function (btn) {
      btn.addEventListener("click", function () {
        loadModels(btn, model, workspace);
      });
    });
  }

  function loadModels(btn, model, workspace) {
    var provider = btn.getAttribute("data-provider") || "";
    var status = document.getElementById(btn.getAttribute("data-status") || "");
    var failed = btn.getAttribute("data-failed") || "Model list unavailable.";
    var keyInput = document.getElementById(btn.getAttribute("data-key-input") || "");
    if (!provider) return;
    var payload = { provider: provider, key: keyInput ? keyInput.value : "" };
    if (provider === "anthropic" && workspace && workspace.value) {
      payload.workspace_id = workspace.value;
    }
    btn.disabled = true;
    if (status) status.textContent = "";
    window.LogcarveCSRF.postJson(
      btn.getAttribute("data-models-url") || "/settings/ai/models",
      payload,
    )
      .then(function (response) {
        return response
          .json()
          .then(function (data) {
            return { ok: response.ok, data: data };
          })
          .catch(function () {
            return { ok: false, data: null };
          });
      })
      .then(function (result) {
        btn.disabled = false;
        if (!result.ok || !result.data || !Array.isArray(result.data.models)) {
          if (status) {
            status.textContent = (result.data && result.data.error) || failed;
          }
          return;
        }
        var group = model.querySelector('optgroup[data-provider="' + provider + '"]');
        if (!group) {
          if (status) status.textContent = failed;
          return;
        }
        var keep = model.value;
        while (group.firstChild) group.removeChild(group.firstChild);
        result.data.models.forEach(function (id) {
          var opt = document.createElement("option");
          opt.value = id;
          opt.textContent = id;
          group.appendChild(opt);
        });
        var available = result.data.models.indexOf(keep) !== -1 ? keep : result.data.models[0];
        if (available) model.value = available;
        if (status) {
          if (!result.data.models.length) {
            status.textContent = failed;
          } else {
            var template = btn.getAttribute("data-loaded-template") || "{count}";
            status.textContent = template.replace("{count}", String(result.data.models.length));
          }
        }
      })
      .catch(function () {
        btn.disabled = false;
        if (status) status.textContent = failed;
      });
  }
})();
