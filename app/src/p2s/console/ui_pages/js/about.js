/* ==================== 关于 ==================== */
async function loadAbout(c){
  let a;
  try{ a = await api('/api/about'); }
  catch(e){
    c.innerHTML='<div class="card"><div class="card-b">'+emptyState('alert','读取产品信息失败',e.message)+'</div></div>';
    return;
  }
  const sc=a.scope||{}, rt=a.runtime||{}, ru=a.rules||{}, da=a.data||{};
  const mk=a.patch_markers||{};
  const cves=sc.cves||[];

  c.innerHTML=`
  <div class="page-head"><div><h2>关于</h2>
    <p>${esc(a.product||'见微 Pinpoint')} · ${esc(a.tagline||'')}</p></div></div>

  <div class="card">
    <div class="card-b" style="padding:16px 18px">
      <div class="about-lead">
        本工具回答一个问题：<b>内网里哪些 PHP 运行时真的暴露在 CVE-2026-109618 / 109619 之下，
        哪些只是"看起来像"。</b>
        <br>它不替你下结论，而是把结论的<b>依据</b>摊开：版本号是声明、标记是证据，
        证据不足时降级为"未知"而不是"安全"。
      </div>
    </div>
  </div>

  <div class="grid kpis" style="--kpi-cols:6">
    <div class="kpi hero"><div class="k">${ico('shield','s12')}当前版本</div>
      <div class="v num">${esc(a.version)}</div>
      <div class="d" id="about-ver-sub">${esc(rt.python||'')} · ${esc((rt.platform||'').slice(0,30))}</div></div>
    <div class="kpi quiet"><div class="k">${ico('file','s12')}加固规则</div>
      <div class="v num">${ru.total||0}</div>
      <div class="d">${ru.auto||0} 条可自动执行</div></div>
    <div class="kpi quiet"><div class="k">${ico('list','s12')}已纳管资产</div>
      <div class="v num">${da.assets||0}</div>
      <div class="d">历史扫描 ${da.scans||0} 次</div></div>
    <div class="kpi quiet kpi-text"><div class="k">${ico('target','s12')}覆盖漏洞</div>
      <div class="v mono">${cves.map(x=>esc(x.replace('CVE-',''))).join('<br>')}</div>
      <div class="d">${cves.length} 个 CVE</div></div>
    <div class="kpi quiet"><div class="k">${ico('check','s12')}判定基线</div>
      <div class="v num">${Object.keys(sc.fixed_releases||{}).length}</div>
      <div class="d">条 PHP 分支有修复版本</div></div>
  </div>

  <!-- 软件更新：独立卡片，入口在关于页也方便；与侧栏底部版本按钮共用 /api/version -->
  <div class="card" style="margin-top:14px">
    <div class="card-h"><h3>软件更新</h3><div class="sp"></div>
      <span class="muted" style="font-size:var(--fs-xs)" id="about-ver-meta"></span></div>
    <div class="card-b" id="about-ver-body">
      <div class="muted">正在检查 GitHub Releases …</div>
    </div>
  </div>

  <div class="card" style="margin-top:14px">
    <div class="card-h"><h3>能力链路</h3><div class="sp"></div>
      <span class="muted" style="font-size:var(--fs-xs)">五段闭环 · 每一段都能追溯到具体实现</span></div>
    <div class="card-b">
      <div class="flow">
        ${(a.capabilities||[]).map((x,i)=>`<div class="flow-step">
          <div class="flow-n">${i+1}</div>
          <div class="flow-k">${esc(x.k)}</div>
          <div class="flow-v">${esc(x.v)}</div>
        </div>`).join('')}
      </div>
    </div>
  </div>

  <div class="row" style="margin-top:14px;align-items:stretch">
    <div class="card" style="flex:1 1 340px">
      <div class="card-h"><h3>判定依据</h3><div class="sp"></div>
        ${mk.all_branches_distinguishable
          ? tag('ok','三分支可区分')
          : tag('warn','存在不可区分标记')}</div>
      <div class="card-b">
        <div class="hint" style="line-height:1.85;color:var(--text-2)">
          判断「是否已打补丁」靠<b>二进制标记</b>与<b>运行时探针</b>，<b>不只看版本号</b> ——
          版本号是声明，标记才是证据。
          ${mk.verified_on?`来源：官方镜像配对提取（实测 ${esc(mk.verified_on)}）。`:''}
        </div>
        <div class="kv" style="margin-top:12px">
          <dt>二进制标记</dt><dd><b>${mk.binary_markers||0}</b> 条</dd>
          <dt>运行时探针</dt><dd><b>${mk.runtime_probes||0}</b> 条</dd>
          <dt>覆盖分支</dt><dd><b>${(mk.branches||[]).length}</b> 个
            <span class="muted" style="font-size:var(--fs-xs)">（${(mk.branches||[]).map(x=>esc(x.branch||'')).filter(Boolean).join(' / ')||'—'}）</span></dd>
          <dt>配对样本</dt><dd class="mono" style="font-size:var(--fs-xs)">
            ${(mk.branches||[]).map(x=>esc(x.unpatched)+' vs '+esc(x.patched)).join(' · ')||'-'}</dd>
        </div>
        <div class="hint" style="margin-top:12px;padding-top:10px;border-top:1px solid var(--border);line-height:1.75">
          <b>冲突降级为「未知」</b>：当版本号、二进制标记、changelog 三者互相矛盾时，
          本工具不猜 —— 直接标为待确认，并把冲突原因写进判定说明。
          这也是「待确认」存在的意义：<b>证据不足时宁可说不确定，也不说安全。</b>
        </div>
      </div>
    </div>
    <div class="card" style="flex:1 1 340px">
      <div class="card-h"><h3>修复基线与覆盖</h3></div>
      <div class="card-b">
        <div class="hint" style="line-height:1.8;color:var(--text-2);margin-bottom:10px">
          每条 PHP 分支对应一个含漏洞修复的最小版本；资产版本<b>低于</b>基线即判为暴露。
        </div>
        <div class="base-list">
          ${Object.entries(sc.fixed_releases||{}).map(([k,v])=>`<div class="base-row">
            <span class="base-k mono">${esc(k)}</span>
            <span class="base-arrow">→</span>
            <span class="base-v mono">${esc(v)}</span>
          </div>`).join('')}
        </div>
        <div class="kv" style="margin-top:12px">
          <dt>加固层次</dt><dd>${(sc.layers||[]).map(x=>tag('mute',x)).join(' ')}
            <span class="muted" style="font-size:var(--fs-xs)">（${(sc.layers||[]).length} 层，从 php.ini 到 K8s）</span></dd>
          <dt>数据目录</dt><dd class="mono" style="font-size:var(--fs-xs)">${esc(da.dir||'')}</dd>
        </div>
      </div>
    </div>
  </div>

  <div class="card" style="margin-top:14px;border-left:2px solid var(--warn-border)">
    <div class="card-h"><h3>使用边界</h3><div class="sp"></div>
      ${tag('warn','请勿忽略')}</div>
    <div class="card-b">
      <ul class="boundary">
        ${(a.boundaries||[]).map(x=>`<li>${esc(x)}</li>`).join('')}
      </ul>
    </div>
  </div>`;

  /* 异步查版本更新。失败降级为"检查失败"，不影响关于页其它内容。
     与侧栏底部版本面板走同一 /api/version（后端缓存 24h）。 */
  renderAboutVersion(a.version);
}

async function renderAboutVersion(current){
  const body=$('#about-ver-body'), meta=$('#about-ver-meta'), sub=$('#about-ver-sub');
  if(!body) return;
  let d;
  try{ d=await api('/api/version') }
  catch(e){
    body.innerHTML=`<div class="muted">检查失败：${esc(e.message||e)}</div>`;
    return;
  }
  // 状态判定与侧栏版本面板保持一致：一律拿线上版本与**当前运行版本**比
  const cmp = d.error || !d.latest ? 0 : verCmpLocal(d.latest, current);
  const hasUpdate = cmp > 0;
  const published = d.published_at ? new Date(d.published_at).toLocaleDateString('zh-CN') : '';

  // 关于页"当前版本"卡片的副文本加一行状态
  if (sub) {
    const old = sub.textContent;
    if (d.error) {
      sub.innerHTML = old + ' · <span class="muted">更新检查失败</span>';
    } else if (hasUpdate) {
      sub.innerHTML = old + ' · <span style="color:var(--danger);font-weight:600">有新版本 v' + esc(d.latest) + '</span>';
    } else if (d.latest) {
      sub.innerHTML = old + ' · <span style="color:var(--ok)">已是最新</span>';
    }
  }
  if (meta && d.checked_at) {
    meta.textContent = '最后检查：' + esc(d.checked_at.replace('T', ' ').slice(0, 16));
  }

  let statusHtml;
  if (d.error) {
    statusHtml = `<div class="hint" style="padding:10px 12px;background:var(--surface-2);
      border:1px solid var(--border);border-radius:var(--r);color:var(--text-2)">
      ${esc(d.error)}
      <div class="muted" style="font-size:var(--fs-xs);margin-top:6px">
        这不影响工具的检测与加固功能；可稍后点"重新检查"再试。</div>
    </div>`;
  } else if (hasUpdate) {
    statusHtml = `<div class="ver-head">
      <div><span style="font-size:var(--fs-l);color:var(--danger);font-weight:650">发现新版本 v${esc(d.latest)}</span>
        ${published ? `<span class="muted" style="margin-left:8px;font-size:var(--fs-xs)">${esc(published)} 发布</span>` : ''}
      </div>
      <a class="btn primary sm" href="${esc(d.html_url)}" target="_blank" rel="noopener">
        ${ico('globe', 's12')} 查看 Release
      </a>
    </div>
    ${d.notes ? `<div style="margin-top:10px">
      <div class="muted" style="font-size:var(--fs-xs);margin-bottom:6px">本次更新内容</div>
      <pre class="ver-notes-body" style="margin:0">${esc(d.notes)}</pre>
    </div>` : ''}`;
  } else if (d.latest) {
    // 版本相同，或本地更高（开发版/预发布）—— 两种情况都**无需更新**，
    // 但本地更高时要顺带说明线上号，免得用户以为自己在用旧版。
    statusHtml = `<div class="ver-head">
      <div><span style="font-size:var(--fs-l);color:var(--ok);font-weight:650">已是最新版本</span>
        ${cmp < 0 ? `<span class="muted" style="margin-left:8px;font-size:var(--fs-xs)">
          线上发布版为 v${esc(d.latest)}${published ? '（' + esc(published) + '）' : ''}，当前版本更高</span>` : ''}
      </div>
      <a class="btn sm ghost" href="${esc(d.html_url)}" target="_blank" rel="noopener">
        ${ico('globe', 's12')} GitHub
      </a>
    </div>`;
  } else {
    statusHtml = `<div class="muted">线上暂无发布版本</div>`;
  }
  body.innerHTML=`
    <div class="ver-current">
      <span class="muted" style="font-size:var(--fs-xs)">当前运行版本</span>
      <span class="mono" style="margin-left:8px;font-weight:650">v${esc(current||'')}</span>
    </div>
    <div style="margin-top:10px">${statusHtml}</div>
    <div style="margin-top:12px;display:flex;gap:8px">
      <button class="btn sm" onclick="renderAboutVersion('${esc(current||'')}')">
        ${ico('refresh','s12')} 重新检查
      </button>
    </div>`;
}
