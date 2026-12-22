// Détection : ce que Nexlog sait reconnaître, ce qu'il a appris, ce qu'il écarte.

import { agir, api, bouton, champ, confirmer, dialogue, formulaire, h, icone, ilya, interrupteur, lire, mot, nombre, onglets, pluriel, quand, remplir, titrePage } from './outils.js';

const ONGLETS = [['/detection', 'Règles'], ['/detection/exceptions', 'Exceptions'], ['/detection/habitudes', 'Habitudes apprises'], ['/detection/ecartes', 'Ce qui a été écarté']];

// ───────────── Règles ─────────────

const SUJETS = { CON: 'Connexions', CPT: 'Comptes', DRO: 'Droits', PRG: 'Programmes', PRO: 'Protection', SYS: 'Système', COR: 'Scénarios d\'attaque', NEX: 'Nexlog lui-même' };
const sujet = (r) => SUJETS[/^NX-([A-Z]{3})/.exec(r.id)?.[1]] || 'Vos règles';

function regle(r) {
  const zoneDecalage = h('span', { class: 'decalage' });
  const texteDecalage = () => (r.decalage === 0 ? 'réglage d\'origine' : `${r.decalage > 0 ? '+' : '\u2212'}${Math.abs(r.decalage)} points`);
  const modifier = async (v) => {
    await api('PATCH', `/api/regles/${encodeURIComponent(r.id)}`, v);
    Object.assign(r, v);
    remplir(zoneDecalage, texteDecalage());
  };
  remplir(zoneDecalage, texteDecalage());
  const pas = (n) => (e) => agir(e, () => modifier({ decalage: Math.max(-30, Math.min(30, r.decalage + n)) }));
  return h('details', { class: `regle ${r.active ? '' : 'eteinte'}`, 'data-cherche': `${r.id} ${r.titre} ${r.description} ${r.mitre.join(' ')}`.toLowerCase() },
    h('summary', null,
      h('span', { class: 'corps' }, h('strong', null, r.titre), h('span', { class: 'discret' }, r.description)),
      h('span', { class: 'cote discret' }, r.signaux > 0 ? [pluriel(r.signaux, 'fois', 'fois'), r.alertes > 0 && `, ${pluriel(r.alertes, 'alerte', 'alertes')}`] : 'jamais vue'),
      !r.active && h('span', { class: 'etiquette gris' }, 'Désactivée'), icone('bas', 20)),
    h('div', { class: 'regle-corps' },
      h('p', null, h('strong', null, 'Exemple d\'alerte : '), r.exemple),
      r.pourquoi && h('p', null, r.pourquoi),
      !r.scenario && [h('p', null, `Gravité de départ : ${r.score} sur 100. Le contexte la fait varier :`),
        r.facteurs.length > 0 && h('ul', { class: 'facteurs' }, r.facteurs.map((f) => h('li', { class: f.points > 0 ? 'plus' : 'moins' }, h('b', null, `${f.points > 0 ? '+' : '\u2212'}${Math.abs(f.points)}`), h('span', null, f.texte))))],
      r.annulation && h('p', null, h('strong', null, 'S\'annule d\'elle-même : '), r.annulation),
      r.faux_positifs.length > 0 && h('p', null, h('strong', null, 'Fausses alertes connues : '), r.faux_positifs.join(' ; ')),
      h('p', { class: 'discret' }, [r.id, r.mitre.length && `MITRE ATT&CK ${r.mitre.join(', ')}`, r.iso.length && `ISO 27001 ${r.iso.join(', ')}`, !r.livree && 'règle ajoutée sur ce serveur'].filter(Boolean).join(' ; ')),
      h('p', { class: 'discret' }, `Ces 30 derniers jours : ${pluriel(r.signaux, 'signal', 'signaux')}, dont ${nombre(r.ecartes)} écartés, ${pluriel(r.alertes, 'alerte', 'alertes')}, ${nombre(r.normaux)} jugées normales.`),
      h('div', { class: 'regle-reglages' },
        interrupteur('active', 'Règle active', r.active, { inactif: r.toujours, aide: r.toujours ? 'Cette règle signale un danger trop grave pour être coupée. Vous pouvez créer une exception précise.' : null, change: (e) => agir(null, () => modifier({ active: e.target.checked }), e.target.checked ? 'Règle activée' : 'Règle désactivée') }),
        !r.toujours && h('div', { class: 'pas' }, h('span', null, 'Sensibilité'), h('button', { type: 'button', class: 'rond', 'aria-label': 'Moins sensible', onclick: pas(-5) }, '\u2212'), zoneDecalage, h('button', { type: 'button', class: 'rond', 'aria-label': 'Plus sensible', onclick: pas(5) }, '+')))));
}

async function regles(zone) {
  const d = await lire('/api/regles');
  const cherche = h('input', { type: 'search', placeholder: 'Chercher une règle, un numéro MITRE', 'aria-label': 'Chercher une règle' });
  const groupes = new Map();
  for (const r of d.regles) groupes.set(sujet(r), [...(groupes.get(sujet(r)) || []), r]);
  const sections = [...groupes].map(([t, l]) => h('section', null, h('h2', null, `${t} (${l.length})`), h('div', { class: 'regles' }, l.map(regle))));
  cherche.addEventListener('input', () => {
    const v = cherche.value.trim().toLowerCase();
    for (const s of sections) {
      let n = 0;
      for (const r of s.querySelectorAll('.regle')) { r.hidden = !r.dataset.cherche.includes(v); n += !r.hidden; }
      s.hidden = n === 0;
    }
  });
  remplir(zone,
    h('p', { class: 'chapeau' }, `${d.regles.length} règles, au format ouvert Sigma. Chacune donne un `, mot('score', 'score'), ' de départ, que le contexte augmente ou diminue.'),
    d.erreurs.length > 0 && h('div', { class: 'bande' }, icone('alerte', 20), h('div', null, h('strong', null, 'Des règles ajoutées sur le serveur n\'ont pas pu être lues :'), h('ul', null, d.erreurs.map((e) => h('li', null, e))))),
    h('div', { class: 'recherche' }, icone('recherche', 18), cherche), sections);
}

// ───────────── Exceptions ─────────────

const GENRES = { reponse: 'Réponse à une alerte', intervention: 'Intervention', manuelle: 'Ajoutée à la main' };

function ajouterException(ctx, d, machines) {
  dialogue('Nouvelle exception', (fermer) => [
    h('p', null, 'Nexlog continuera de noter ce qui correspond, mais ne vous alertera plus. Restez précis : une exception trop large peut cacher une vraie attaque.'),
    formulaire([
      champ('regle', 'Pour quelle règle ?', { choix: [['', 'Toutes les règles'], ...d.regles.filter((r) => !r.scenario).map((r) => [r.id, r.titre])] }),
      champ('machine', 'Sur quelle machine ?', { choix: [['', 'Toutes les machines'], ...machines.map((m) => [String(m.id), m.surnom || m.nom])] }),
      h('div', { class: 'duo' }, champ('compte', 'Compte', { facultatif: true, max: 100 }), champ('ip', 'Adresse ou réseau', { facultatif: true, exemple: '192.168.1.0/24', max: 60 })),
      champ('contient', 'L\'événement contient', { facultatif: true, max: 200, exemple: 'C:\\Sauvegarde\\veeam.exe' }),
      champ('motif', 'Pourquoi est-ce normal ?', { requis: true, max: 200 }),
      champ('jours', 'Pendant', { choix: [['30', '30 jours'], ['180', '6 mois'], ['365', '1 an'], ['0', 'Toujours']] }),
    ], 'Ajouter l\'exception', async (v) => {
      await api('POST', '/api/exceptions', { ...v, regle: v.regle || null, machine: v.machine ? Number(v.machine) : null, jours: Number(v.jours) });
      fermer();
      await ctx.recharger();
    }, { avant: bouton('Annuler', 'clair', fermer) }),
  ], { classe: 'large' });
}

async function exceptions(zone, ctx) {
  const [d, r, m] = await Promise.all([lire('/api/exceptions'), lire('/api/regles'), lire('/api/machines')]);
  remplir(zone,
    h('div', { class: 'barre' }, h('p', { class: 'chapeau' }, 'Ce que vous avez déclaré ', mot('exception', 'normal'), '. Nexlog le note sans vous déranger.'),
      ctx.technicien && bouton('Ajouter une exception', 'nuit', () => ajouterException(ctx, r, m.machines), { icone: 'plus' })),
    d.exceptions.length === 0 ? h('p', { class: 'rien' }, 'Aucune exception pour l\'instant.')
      : h('table', { class: 'tableau' }, h('thead', null, h('tr', null, ['Motif', 'Concerne', 'Jusqu\'à', 'Utilisée', ''].map((t) => h('th', { scope: 'col' }, t)))),
        h('tbody', null, d.exceptions.map((x) => h('tr', null,
          h('td', { 'data-titre': 'Motif' }, h('strong', null, x.motif), h('br'), h('span', { class: 'discret' }, `${GENRES[x.genre] || 'Exception'}, ${x.auteur}, ${quand(x.cree, false)}`)),
          h('td', { 'data-titre': 'Concerne' }, [x.regle_titre || (x.genre === 'intervention' ? 'Changements ordinaires' : 'Toutes les règles'), x.machine, x.compte && `compte ${x.compte}`, x.ip, x.contient && `contient « ${x.contient} »`].filter(Boolean).join(', ')),
          h('td', { 'data-titre': 'Fin' }, x.expire ? quand(x.expire, x.genre === 'intervention') : 'Toujours'),
          h('td', { 'data-titre': 'Utilisée' }, x.utilisations ? [pluriel(x.utilisations, 'fois', 'fois'), h('br'), h('span', { class: 'discret' }, ilya(x.derniere))] : 'jamais'),
          h('td', null, ctx.technicien && h('button', { type: 'button', class: 'rond', title: 'Supprimer', 'aria-label': `Supprimer l'exception ${x.motif}`, onclick: (e) => agir(e, async () => { await api('DELETE', `/api/exceptions/${x.id}`); await ctx.recharger(); }, 'Exception supprimée') }, icone('corbeille', 18))))))));
}

// ───────────── Habitudes ─────────────

async function habitudes(zone, ctx) {
  const d = await lire('/api/habitudes');
  const GENRE = { connexion: 'Connexions', sudo: 'Droits d\'administrateur', tache: 'Tâches et services', programme: 'Programmes', usb: 'Clés USB' };
  remplir(zone,
    h('p', { class: 'chapeau' }, d.total > 0 ? `${pluriel(d.total, 'comportement reconnu', 'comportements reconnus')} comme habituels ici. Ils font baisser le score des signaux qui leur ressemblent.` : ''),
    d.habitudes.length === 0 ? h('p', { class: 'rien' }, 'Nexlog observe. Les premières habitudes apparaîtront dans quelques jours.')
      : h('table', { class: 'tableau' }, h('thead', null, h('tr', null, ['Habitude', 'Vue pour la première fois', 'Dernière fois', 'Jours', ''].map((t) => h('th', { scope: 'col' }, t)))),
        h('tbody', null, d.habitudes.map((x) => h('tr', null,
          h('td', { 'data-titre': 'Habitude' }, h('strong', null, x.libelle), GENRE[x.genre] && [h('br'), h('span', { class: 'discret' }, GENRE[x.genre])]),
          h('td', { 'data-titre': 'Première fois' }, quand(x.premier, false)), h('td', { 'data-titre': 'Dernière fois' }, ilya(x.dernier)), h('td', { 'data-titre': 'Jours' }, nombre(x.jours)),
          h('td', null, ctx.technicien && bouton('Oublier', 'lien', () => confirmer('Oublier cette habitude ?', `Nexlog se remettra à signaler « ${x.libelle} » comme quelque chose de nouveau.`, 'Oublier', async () => { await api('DELETE', `/api/habitudes/${x.cle}`); await ctx.recharger(); }, false))))))));
}

// ───────────── Écartés ─────────────

async function ecartes(zone) {
  const d = await lire('/api/ecartes');
  remplir(zone,
    h('p', { class: 'chapeau' }, 'Les ', mot('signal', 'signaux'), ' que Nexlog a jugés sans danger, et pourquoi. Rien n\'est caché : vous pouvez toujours vérifier.'),
    d.ecartes.length === 0 ? h('p', { class: 'rien' }, 'Rien n\'a été écarté pour l\'instant.')
      : h('table', { class: 'tableau' }, h('thead', null, h('tr', null, ['Signal', 'Pourquoi il a été écarté', 'Score', 'Quand'].map((t) => h('th', { scope: 'col' }, t)))),
        h('tbody', null, d.ecartes.map((x) => h('tr', null,
          h('td', { 'data-titre': 'Signal' }, h('strong', null, x.titre), h('br'), h('span', { class: 'discret' }, [x.machine, x.compte && `compte ${x.compte}`, x.ip, x.nombre > 1 && `${nombre(x.nombre)} fois`].filter(Boolean).join(', '))),
          h('td', { 'data-titre': 'Raison' }, x.motif), h('td', { 'data-titre': 'Score' }, String(x.score)), h('td', { 'data-titre': 'Quand' }, ilya(x.dernier)))))));
}

export async function afficher(zone, [onglet], ctx) {
  const corps = h('div', { class: 'corps-onglet' });
  const f = { exceptions, habitudes, ecartes }[onglet] || regles;
  await f(corps, ctx);
  const ici = onglet && f !== regles ? `/detection/${onglet}` : '/detection';
  remplir(zone, titrePage('Détection'), onglets('Rubriques', ONGLETS, ici), corps);
  return { titre: ONGLETS.find(([v]) => v === ici)[1] };
}
