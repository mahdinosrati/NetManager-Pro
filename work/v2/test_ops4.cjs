const assert=require('assert'),fs=require('fs'),vm=require('vm')
const html=fs.readFileSync(__dirname+'/Assistant.html','utf8')
const ctx={};vm.runInNewContext(html.slice(html.indexOf('function vlanPlan4('),html.indexOf('function simulate4(')),ctx)
const p=[{name:'Gi0/1',vlan:'10',state:'connected'},{name:'Gi0/2',vlan:'trunk',state:'connected'}]
assert.equal(ctx.vlanPlan4(p,'Gi0/1 Gi0/1','20').lines.length,3)
assert.equal(ctx.vlanPlan4(p,'Gi0/1','10').lines.length,0)
for(const v of ['1002','0','4095','10\nreload'])assert.throws(()=>ctx.vlanPlan4(p,'Gi0/1',v))
assert.throws(()=>ctx.vlanPlan4(p,'Gi0/2','10'))
console.log('PASS VLAN preview, trunk exclusion, validation')

vm.runInNewContext(html.slice(html.indexOf('function impactGraph('),html.indexOf('function enterprise4(')),ctx)
const devices=[{name:'core',nodes:[['sw1']]},{name:'sw1',nodes:[['sw2']]},{name:'sw2',nodes:[]}]
assert.equal(ctx.impactGraph(devices,'core',['sw1'])[2][2],undefined)
devices[0].nodes.push(['sw2'])
assert.equal(ctx.impactGraph(devices,'core',['sw1'])[2][2],1)
console.log('PASS graph cut and redundant link')
