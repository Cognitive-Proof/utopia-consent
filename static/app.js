// QR codes: a button with data-exchange asks for one, shows it, and waits until the wallet is done.
let current

async function start(button) {
  const box = document.querySelector('[data-code]')
  const [qr, text, link] = ['[data-qr]', '[data-text]', '[data-link-row]'].map((s) => box.querySelector(s))
  const run = (current = {})
  const say = (words) => { text.textContent = words }
  const fail = (words) => {
    if (run !== current) return
    qr.replaceChildren()
    link.hidden = true
    say(words)
    button.disabled = false
  }
  document.querySelectorAll('[data-exchange]').forEach((b) => { b.disabled = b === button })
  box.hidden = false
  qr.replaceChildren()
  link.hidden = true
  say('One moment…')
  try {
    const response = await fetch(button.dataset.exchange, { method: 'POST' })
    if (!response.ok) return fail(response.headers.get('x-problem') ?? 'That did not work. Try again.')
    const offered = await response.json()
    if (run !== current) return
    const svg = new DOMParser().parseFromString(offered.qr, 'image/svg+xml').documentElement
    svg.setAttribute('width', '100%')
    svg.removeAttribute('height')
    svg.setAttribute('role', 'img')
    svg.setAttribute('aria-label', 'QR code for your wallet')
    qr.replaceChildren(document.importNode(svg, true))
    link.hidden = false
    link.querySelector('[data-copy]').onclick = async (e) => {
      await navigator.clipboard.writeText(offered.link)
      e.target.textContent = 'Copied'
    }
    say('Scan this with your wallet.')
    box.scrollIntoView({ behavior: 'smooth', block: 'nearest' })
    for (let misses = 0; run === current; ) {
      await new Promise((done) => setTimeout(done, 1000))
      let state
      try {
        const answer = await fetch(`/exchanges/${offered.id}`)
        if (answer.status === 404) return fail('This code is no longer valid. Try again.')
        state = await answer.json()
        misses = 0
      } catch {
        if (++misses > 30) return fail('The registry can’t be reached. Try again later.')
        continue
      }
      if (run !== current) return
      if (state.state === 'failed') return fail(`It didn’t work: ${state.text}. You can try again.`)
      if (state.state === 'done') return state.next ? location.assign(state.next) : location.reload()
      if (state.state === 'going') {
        qr.replaceChildren()
        link.hidden = true
        say(state.text)
      }
    }
  } catch {
    fail('The registry can’t be reached. Try again later.')
  }
}

document.addEventListener('click', (e) => {
  const button = e.target.closest?.('[data-exchange]')
  if (button) start(button)
})

// Who to ask: a box for each person
const people = document.querySelector('[data-people]')
if (people) {
  const most = Number(people.dataset.people)
  const add = people.querySelector('[data-add]')
  const rows = () => [...people.querySelectorAll('.person')]
  const box = (row) => row.querySelector('input')
  const needed = box(rows()[0]).required
  const update = () => {
    const all = rows()
    all.forEach((row, n) => {
      row.querySelector('[data-remove]').hidden = all.length === 1
      // The first is needed if anyone is; an empty one after it is nobody
      box(row).required = needed && n === 0
    })
    add.disabled = all.length >= most
  }
  const another = () => {
    const row = rows()[0].cloneNode(true)
    box(row).value = ''
    add.before(row)
    return row
  }
  add.addEventListener('click', () => {
    const row = another()
    update()
    box(row).focus()
  })
  people.addEventListener('click', (e) => {
    const row = e.target.closest('[data-remove]')?.closest('.person')
    if (!row) return
    const next = row.nextElementSibling.matches('.person') ? row.nextElementSibling : row.previousElementSibling
    row.remove()
    update()
    box(next).focus()
  })
  // A list pasted into one box goes into as many as it needs
  people.addEventListener('paste', (e) => {
    const row = e.target.closest('.person')
    const emails = (e.clipboardData?.getData('text') ?? '').split(/[\s,;]+/).filter(Boolean)
    if (!row || emails.length < 2 || rows().length - 1 + emails.length > most) return
    e.preventDefault()
    box(row).value = emails[0]
    emails.slice(1).forEach((email) => { box(another()).value = email })
    update()
  })

  // The only rights holder has nobody to ask
  const holders = document.querySelector('select[name=rightsHolders]')
  const show = () => { people.hidden = people.disabled = holders.value === 'sole' }
  if (holders) {
    holders.addEventListener('change', show)
    show()
  }
}
