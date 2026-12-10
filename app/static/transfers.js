/* Ğ1 Virements — ergonomie du formulaire « Créer un virement récurrent ».
 *
 * Affiche uniquement le champ de planification correspondant à la périodicité
 * choisie (« Jour du mois », « Jour de la semaine », « Intervalle en jours »).
 *
 * Amélioration progressive : sans JavaScript, les trois champs restent visibles
 * et le serveur ignore de toute façon ceux qui ne concernent pas la périodicité.
 *
 * Fichier externe et non script inline : la CSP du service est `script-src 'self'`.
 */
(function () {
  "use strict";

  // Confirmations des actions irréversibles (exécution réelle, suppression).
  // La CSP `script-src 'self'` interdit les gestionnaires inline
  // (onsubmit=…) : ils étaient donc silencieusement ignorés par le navigateur.
  Array.prototype.forEach.call(
    document.querySelectorAll("form[data-confirm]"),
    function (form) {
      form.addEventListener("submit", function (event) {
        if (!window.confirm(form.getAttribute("data-confirm"))) {
          event.preventDefault();
        }
      });
    }
  );

  var select = document.getElementById("periodicity");
  if (!select) {
    return;
  }

  var groups = document.querySelectorAll("[data-period]");
  if (!groups.length) {
    return;
  }

  function apply() {
    var current = select.value;
    Array.prototype.forEach.call(groups, function (group) {
      var active = group.getAttribute("data-period") === current;
      group.hidden = !active;
      // Les champs masqués ne sont pas envoyés : aucune valeur trompeuse ne
      // peut être transmise pour une périodicité qui ne les utilise pas.
      Array.prototype.forEach.call(group.querySelectorAll("input, select"), function (field) {
        field.disabled = !active;
      });
    });
  }

  select.addEventListener("change", apply);
  apply();
})();
