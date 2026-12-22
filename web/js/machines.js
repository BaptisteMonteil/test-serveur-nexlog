// Les machines surveillées, et l'ajout d'une nouvelle.

import { aCopier, api, bouton, champ, confirmer, de, dialogue, formulaire, h, icone, ilya, interrupteur, lien, lire, mot, nombre, octets, pluriel, quand, remplir, titrePage, vide } from './outils.js';

const ETATS = { active: 'coche', eteinte: 'eteinte', absente: 'lune', muette: 'alerte', arretee: 'alerte' };

function carte(m, ctx) {
  return h('li', null, h('button', { type: 'button', class: `carte machine ${m.etat}`, onclick: () => fiche(m, ctx) },
    h('span', { class: 'machine-icone' }, icone(m.role === 'serveur' ? 'serveur' : 'machine', 26)),
    h('span', { class: 'corps' },
      h('strong', null, m.surnom || m.nom, m.importante && h('span', { class: 'etoile', title: 'Machine importante' }, icone('etoile', 16), h('span', { class: 'hors-ecran' }, ' (importante)'))),
      h('span', { class: 'discret' }, [m.surnom && m.nom, m.systeme.replace(/ \(build.*\)/, '')].filter(Boolean).join(', ')),
      h('span', { class: `machine-etat ${m.etat}` }, icone(ETATS[m.etat], 16), m.phrase)),
    m.alertes > 0 && h('span', { class: 'compteur', title: pluriel(m.alertes, 'alerte à traiter', 'alertes à traiter') }, nombre(m.alertes), h('span', { class: 'hors-ecran' }, ' alertes'))));
}

function fiche(m, ctx) {
  dialogue(m.surnom || m.nom, (fermer) => [
    h('p', { class: `machine-etat ${m.etat}` }, icone(ETATS[m.etat], 18), m.phrase, m.etat !== 'active' && `, vue ${ilya(m.vu)}`),
    h('dl', { class: 'faits' },
      [['Nom', m.nom], ['Système', m.systeme], ['Adresse', m.ip], ['Surveillée depuis', quand(m.cree, false)], ['Événements utiles en 24 heures', nombre(m.evenements_24h)],
        ['Administrateurs', m.admins.length ? m.admins.join(', ') : 'inconnus'],
        ['Agent', `version ${m.version}${m.memoire_ko ? `, ${octets(m.memoire_ko * 1024)} de mémoire, ${String(m.cpu_pourcent).replace('.', ',')} % du processeur` : ''}`],
        Math.abs(m.derive_ms) > 120000 && ['Horloge', `décalée de ${Math.round(Math.abs(m.derive_ms) / 60000)} min : activez le réglage automatique de l'heure`],
      ].filter(Boolean).map(([c, v]) => h('div', null, h('dt', null, c), h('dd', null, v)))),
    m.sources.length > 0 && h('details', { class: 'discret' }, h('summary', null, 'Journaux lus sur cette machine'),
      h('ul', { class: 'sources' }, m.sources.map((s) => h('li', { class: s.ok ? 'ok' : s.detail.startsWith('absent') ? 'absent' : 'non' }, icone(s.ok ? 'coche' : s.detail.startsWith('absent') ? 'info' : 'alerte', 16), h('span', null, s.nom, s.detail && ` : ${s.detail}`))))),
    ctx.technicien && formulaire([
      champ('surnom', 'Nom affiché', { valeur: m.surnom, max: 60, exemple: 'Ordinateur de la comptabilité', facultatif: true }),
      champ('role', 'C\'est…', { choix: [['poste', 'un ordinateur de travail'], ['serveur', 'un serveur, allumé en permanence']], valeur: m.role, aide: 'Nexlog s\'inquiète du silence d\'un serveur, pas de celui d\'un ordinateur éteint le soir.' }),
      interrupteur('importante', 'Machine importante', m.importante, { aide: 'Ce qui s\'y passe pèse plus lourd : comptabilité, dossiers clients, sauvegardes.' }),
    ], 'Enregistrer', async (v) => {
      await api('PATCH', `/api/machines/${m.id}`, { surnom: v.surnom, role: v.role, importante: !!v.importante });
      fermer();
      await ctx.recharger();
    }, {
      avant: bouton('Ne plus surveiller', 'lien danger', () => confirmer('Ne plus surveiller cette machine ?', `Nexlog refusera dès maintenant tout message ${de(m.surnom || m.nom)}. Ses anciens événements sont conservés. Pensez à désinstaller l'agent sur la machine.`, 'Ne plus surveiller', async () => {
        await api('DELETE', `/api/machines/${m.id}`);
        fermer();
        await ctx.recharger();
      })),
    }),
    h('div', { class: 'actions gauche' }, lien(`/alertes?vue=toutes&machine=${m.id}`, { class: 'bouton lien' }, 'Ses alertes'), ctx.technicien && lien(`/journaux?machine=${m.id}`, { class: 'bouton lien' }, 'Ses journaux')),
  ]);
}

// ───────────── Ajouter une machine ─────────────

function ajouter(ctx) {
  let minuteur;
  dialogue('Ajouter une machine', (fermer) => {
    const zone = h('div');
    const options = { heures: 24, machines: 1 };
    let commandes = null;
    let systeme = /Win/.test(navigator.userAgent) ? 'windows' : 'linux';

    const GUIDE = {
      windows: ['Sur l\'ordinateur à surveiller, faites un clic droit sur le bouton Démarrer, puis choisissez « Terminal (administrateur) » ou « Windows PowerShell (administrateur) ».', 'Collez cette commande et appuyez sur Entrée.'],
      linux: ['Sur la machine à surveiller, ouvrez un terminal.', 'Collez cette commande et appuyez sur Entrée. Elle demande votre mot de passe d\'administrateur.'],
    };

    async function preparer() {
      remplir(zone, h('div', { class: 'chargement' }));
      try {
        commandes = await api('POST', '/api/jetons', options);
        dessiner();
        guetter();
      } catch (e) {
        remplir(zone, h('p', { class: 'erreur-form' }, icone('alerte', 18), e.message));
      }
    }

    function dessiner() {
      const manque = !commandes.paquets.some((p) => p.includes(systeme));
      remplir(zone,
        h('div', { class: 'bascule grande', role: 'group', 'aria-label': 'Système de la machine' }, [['windows', 'Windows'], ['linux', 'Linux']].map(([v, t]) => h('button', { type: 'button', 'aria-pressed': String(v === systeme), onclick: () => { systeme = v; dessiner(); } }, t))),
        manque ? h('p', { class: 'erreur-form' }, icone('alerte', 18), `Le programme pour ${systeme === 'windows' ? 'Windows' : 'Linux'} n'est pas présent sur ce serveur. Il se place dans /usr/share/nexlog/agents.`)
          : h('ol', { class: 'gestes' }, h('li', null, GUIDE[systeme][0]), h('li', null, GUIDE[systeme][1], aCopier(commandes[systeme], 'Copier la commande', true)), h('li', null, 'C\'est tout. La machine apparaît ici en quelques secondes.')),
        !manque && h('div', { class: 'guet', id: 'guet', role: 'status' }, h('span', { class: 'radar' }), h('span', null, 'En attente de la machine…')),
        h('details', { class: 'discret' }, h('summary', null, options.machines > 1 ? `Commande valable pour ${options.machines} machines, ${options.heures} heures` : `Plusieurs machines à installer ?`),
          formulaire([h('div', { class: 'duo' },
            champ('machines', 'Nombre de machines', { type: 'number', min: 1, max: 500, valeur: options.machines, requis: true }),
            champ('heures', 'Commande valable', { choix: [['1', '1 heure'], ['24', '24 heures'], ['168', '7 jours'], ['720', '30 jours']], valeur: String(options.heures) }))],
          'Préparer une nouvelle commande', async (v) => { options.machines = Number(v.machines); options.heures = Number(v.heures); await preparer(); }, { genre: 'clair' }),
          h('p', { class: 'aide' }, 'La commande contient un jeton à usage limité. Passé ce délai, elle ne sert plus à rien.')));
    }

    async function guetter() {
      const avant = new Set((await lire('/api/machines')).machines.map((m) => `${m.id} ${m.cree}`));
      clearInterval(minuteur);
      minuteur = setInterval(async () => {
        const d = await lire('/api/machines').catch(() => null);
        const neuves = d?.machines.filter((m) => !avant.has(`${m.id} ${m.cree}`)) || [];
        if (neuves.length === 0) return;
        const g = zone.querySelector('#guet');
        if (!g) return;
        g.classList.add('trouve');
        remplir(g, icone('coche', 22), h('span', null, neuves.length === 1 ? [h('strong', null, neuves[0].nom), ' est maintenant surveillée.'] : `${neuves.length} machines sont maintenant surveillées.`));
        if (neuves.length >= options.machines) clearInterval(minuteur);
      }, 3000);
    }
    preparer();
    return [zone, h('div', { class: 'actions' }, bouton('Fermer', 'clair', fermer))];
  }, { classe: 'large', surFermeture: () => { clearInterval(minuteur); if (location.search.includes('ajouter')) history.replaceState(null, '', '/machines'); ctx.recharger(); } });
}

export async function afficher(zone, _, ctx) {
  let dernier = '';
  async function dessiner() {
    const { machines } = await lire('/api/machines');
    const cle = JSON.stringify(machines.map(({ cpu_pourcent, memoire_ko, vu, evenements_24h, ...m }) => m));
    if (cle === dernier) return;
    dernier = cle;
    const a = ctx.technicien && bouton('Ajouter une machine', 'nuit', () => ajouter(ctx), { icone: 'plus' });
    const groupes = [['serveur', 'Serveurs'], ['poste', 'Ordinateurs']].map(([r, t]) => [t, machines.filter((m) => m.role === r)]).filter(([, l]) => l.length > 0);
    remplir(zone, titrePage('Machines', a),
      machines.length === 0
        ? vide('Aucune machine surveillée', ctx.technicien ? 'Ajoutez un premier ordinateur : il suffit d\'y coller une commande.' : 'Votre prestataire doit d\'abord installer Nexlog sur vos ordinateurs.')
        : [h('p', { class: 'chapeau' }, 'Chaque machine porte un petit programme, ', mot('agent', 'l\'agent'), ', qui transmet ses journaux de sécurité à Nexlog.'),
          groupes.map(([t, l]) => h('section', null, h('h2', null, t), h('ul', { class: 'grille-machines' }, l.map((m) => carte(m, ctx)))))]);
  }
  await dessiner();
  if (ctx.technicien && new URLSearchParams(location.search).has('ajouter')) queueMicrotask(() => ajouter(ctx));
  return { rafraichir: dessiner };
}

