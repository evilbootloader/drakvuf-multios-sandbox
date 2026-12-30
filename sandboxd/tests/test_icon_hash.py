"""`pe.icon_fuzzy`, CAPE's hash of a program's icon, worked out without Pillow (cape_plugin/icon.py): the same as Pillow's to the last bit,
and for `mimics_icon`, which knows those of Word, PDF readers and others."""
from __future__ import annotations

import base64
import hashlib
import struct
import zlib

import pytest

from sandboxd.postprocessing.plugins.cape_plugin import icon, static
from sandboxd.postprocessing.plugins.cape_plugin.plugins import list_plugins
from sandboxd.postprocessing.plugins.cape_plugin.signatures import load_signatures
from sandboxd.postprocessing.plugins.plugin_base import CapeConfigSection
from sandboxd.tests.test_pe_static import pe as without_resources

pytest.importorskip("pefile")

# Made-up icons (bits a pixel of a bitmap, or a PNG's mode), and the hash Pillow 13 and CAPE's steps give
GOLDEN = (
    ('1', 16, 16,
     'c-qroU|<jcVg(>(1VUUuRL_GU;Q1*AO2NSo3=F4VF)#>fFfcT<F))~9GB7APGB8}=0E*85x*>;wVbT-^h95wuENEn4a8F}kaA09zXzF2L$T-Nr005G|5u5',
     'f4f87686282a8799fc23e8dec6af604e'),
    ('4', 32, 32,
     'c-qroU|>)HVh12*WME;y1)ez_V_;5s!SHtd0S2Rt<qS2s_6+lMjx%tyEnyJW+Qe{u{X+)6pFIq>74jKYM+h?bd~j#b`SXxr%7a3N`OP5=<)dIkgBAy;rWkED7S4@^{4xnbCJYTM9Sq(H'
     'LQ8~xcsTe9NI3RID2p&`%s9fJ(3Ie_44C5FR`$>1kWl00>SYL0X!7(pP-M&C(4o*&py9OifK;FZ10!Rnfzn(yHkUPmb2t{}E)if1SYoko(T*v;5f@Y#*0I_Ic*Kf4+~E;qbizvl08g7Q'
     'KL',
     '2a184ea2bd1752be86eb58c272f2a64e'),
    ('8', 16, 16,
     'c-rOE{WBB@0LJmJ;uO8?U1vBnZOFJ9cgV789jA_5xg}F7QCFSvnk#y{%5IUoBvfX&Y+OrbySkMQc?nak5|_6$b&Pa{=89@+71HfLaC3jaJu{ylo|)(8#|{wa2zB(B!oNk>+0JvTW8Apb'
     'Pue%LsC=(rh0!bGQa7<DHW9sBU^l*x(qt6{Q$_eUMG&xZ6FFllvO8<p`=OfRD+vfagHbqJqaARgBk)ty7FurJmQy2>qY634J+E!7O!1^X%#+Yvr&#*Zkgn7eZs<1tW<G2-k>FmQ&GeEx'
     ')CG<3P+`T*9a%IkYh`(63@&RQ(eqA5k)J!hsZ&XBPUrJDCDmbC{LB+kOcoL{$qt{9Um0oJN?E6XnAuHiJSOK+!bzsDGs9N0nrRiO3<(toBMnG4sG|A(0kjMAk+rq3On(}hqByFK)pF+d'
     'ew0=joKJQjYJD_6dzn$XE*xK}3n67!(Kqhq5A$ZWDIHL*HA3lXMeM6?g4;gOXq`rRh?0io2B@PfS#-aT-odZ9-ZhL#eLRl`1X!46G3-}N!Qm2GUTkE{)0_>v#fTOyV{Vd+-)4m}cuB?s'
     '!w8O#Zoy^VK7JbO!*argYQMRt76ubr`U!U>Czz=T!De)b!f<;Uy0=hx!H~#^41&I1kC(|1iHkGHuTW#HzXe5QINye~asQ|d8EtiVEPcw|QU@gCd&u_4V&|Y8KWJX_B({UDY9W1@Dn2@u'
     'Lc8GsWJ~JExTitne38gOC#F={qn=sE3#l<dSLX4i@Hs|5&LO_139H#+wzoW^b|MnTCSO+R&By(f9O-Zm)wNS7bDf5RxC1MXJnX&payciTj)Mo-ZZU)?XaJG-->mVK(jjT(yLbcq>&4ue'
     'kwfmdn7fUpMBC-k<(9;@(GqSsdXsoGmjyMkTz~y1s_qItTij3JoHH~RUE`|L4k`--yo(>9wN9V%$s%g14`Laa$3$o$7HSFd=r5_epGvlU3%3_IQX<>QieCg|W=k;}n~nGUCZdcl()DH%'
     'Yi!Ts(>I^qCk>qaOG5c#8*WS7h+3qesM8UthYzhU(`o1tF#bLat)`cvRU%3ax6)7+$g=?r+T|5|ajuD^-J_VcmvKmVnCSftte@M1=4l7JB=0!wyn)LfuRt{#z+=Brobt-qE<K35I*ird'
     '2U1mBL-I*iDiXxV*BBws&f)EmCCo^(#V;d^B>{~j1={n#;xyXbS5Vgua49tgvF$GO@@&}b?#%v#Lq}55kDtiN%`Z4xth(@j>mPI<IH5DH^H%4D&O@Dg9U1?fe*kRe9pe',
     '07040acd1f8919a200cab90cd891a2a2'),
    ('8', 40, 16,
     'c-rmC`!^K^0KoCD(}ua1NS?X!h^$1KiiM>!$)h5P9xj*Gs$(~g9_0P18CwsU*IBY#t2|OmDvNbwv7uR`9SWtKIFWX(mgimnz<%7>FMZGX{`Ro~tln($W+hblx2{-=vHwKDYxfSutU_^H'
     'G?TKl0@h|lpw_jXO(o-K`dE|ixSV!jA;I37)UkkHq-I=h+s~zlGU8O4sMSBjKvfx=+hYj#-oeYKDTqrWNzI6*SS+B>bU#`<&tYYo$ez9gR=4Y7UR{gZZ3`+6+~autE>uR%&{P=GX<Cn&'
     'hcA=9yQq{!v&L;Tp*k{R-D0V`F@R^5Gnd5k_~s)6T!Kz>s4ttS_iZ^jUzPJ4g8BRFrHo&GhD7^0!WUi`wmwA9?<nD|fkX(^Fi~_8Bz%s)N+snwMaXM2@c%ZM4v%Wmp55obL@7BVe#D##'
     'pu*=4N_NL^e0d4#r^#%c#%O4oX_*Zkb6?SSM4clG4QPomAS_jfsxEuREkxw5eZ}_567ru&$xd{|X-huwMWa*-bTMuDlXM4PiW_st2u`I}v=XJC+nAU<OjScP8w9i2zfZw~bxveGFX40b'
     'V9uSlCs%zAqTwQrEHA}$Y!3!@v&c!36IZi?=CeH*R+!VCcZHZXDK1uWM!WBGFS(r%Yh}DeLCCVih;%aPo;yg`=rZORr7)bSM5pUR?j$JC`|ThJuGZX<8)4C)%CeCr#u9c@=3GLgpoq|x'
     'yVz=_vAaK$oxML$(({zNf^Y^G6>)Pw&R)w_2KMEVAKt@-h0%1VHj&<Sk;r-*wih&`Fz%sAYDi6m8EMIXA@pfO@SPh|mDx=BpXHC-G4z*s@@VK8Rk;Ez4ZGP?@DBCT8m@X~)BK~5V((ws'
     'x+{r=PU;+%s3RIz<NOH?PG1j4zNef%jZ;KjJ&Lz1iU*G_5D>JP@2|*-mPs+Ld5QkyJ{Aj2sM0-y$xjogb=aeuwS_rn))ARALQ=IFNlMqqC^$ilstSP}CvgnS<b|CdkBcQV{+__d;p-fW'
     'dQ4%SfZ3W&NRAIuH*|w$n*l7t_EMJUfcD8QEUR<zQg)=@p^-qN9^!}1c_LMy{9ZX0pG8nw9FO>eEkuPJ;-Y9HpSo)y_nV10{WLQ^l+jS6i}-d5v!>el;;Vz0F4#eAa5B!hx0sYQaMySS'
     'E)5f`&`+W6ng(8t=XiJLHu?`L(0MIkmDYSl8YJB8jmEIX4==OJX#0K1tvC(ztUb}LbSF#_5*)N`>*l}!|BV}beb%q__VQTc?)LF2*Oe~LPAeQ8mMyhkVz=1lt$XYK3&;Q5KR;11&;',
     'd28495a1fce2cfa32ab419417e8fc2dd'),
    ('16', 16, 16,
     'c-qroU|<jcVg(>(1hcS%9C=@PJ$Zil4@wu6HYrV3o1#{#7N%ydC870G^Oojr-BJ1BEzdw90091CsJZ',
     '67d52d7979ede0390c9c385055fe066c'),
    ('24', 16, 16,
     'c-qroU|<jcVg(>(WRPIM1&$dWgdm@b2OuN_!P#&H$g*$+Xj<TcXu7c4f@~%l8`BD6OvB`&X~(n+s}@}9v4#NF;6hV|X&R<~ajC%!Nvwur^#!hA#A6PoAlAfy)e5Zfh|2`5zQd&pmrpU%'
     '1O7CL8Q>j^3=9oj3=EE)3=G;^fEj`hm}goT7!p7k=M0byq+<mc7*x|37+fX;^AsBcgV06>hJ{W*c^(D^06x>y69',
     '185298776943911989b2f49d9e5554f4'),
    ('32', 24, 24,
     'c-ocLOGp$@6b9hagLXlWjjJAuq*Bbx(wt0ltTt|hpoc{wkwGS8Awm?E1+~$NFe0qz2_jfQ1uaY@-DIFaq(vYR?gG=2!tnH8I2V2nqtU=!4Sf9k=iEE9T13)tvT^3f3YqCM)t9Y5y0i1Y'
     'y<D%O&vNFEbZ%%HZqKcGcYmYy-`*s>H}a(GTE4t!-Yicp6=b$ICG_6ugtj$ok=DAx+LmKm^<s6=nsZgfpHJ=ICMS27NNssis>@1qD|c*H^VNKTFYq(q3w(v&OTIdP(tL$4@YQ^Uf6(~?'
     'U*Ri!b@{KrSMvq_5PXHN<_r9}=GVhN3}4|3`FkjTBjpeN1o@ml`1{~bQ~q_9Kl%c{9{vf-FP1<03SV7*rThZF*YzVVf2HeRoS&+H?q}XV{896L|4-ph!ar{L2PuE(M=U?jSIrmm@4y$D'
     '?*Ypn=X=!h>n!=x;OEbh-|tWC=abDh^q)=s0L?e}CGela|7!W;eAVX5`(FsZhx*@1^L+q63;uG;&;6+DC;DfspL)xm;pQ9j?}9IGKhtUdmF}-v|Nj1RKcWA{<a7U-@DuP4S^nTB%zsRN'
     '>_5)8jP@twA2PoVek=S5+aIC*QR*l7S80Dz<u8X{YyL<0S(Kmq>4(44{3W)Z{JwpMUqJqV&3BCU|1JDw@T=&4^_gGp-k&D;7ifQq;djAbYyFJ6`!z`OJ(A*m=%M%Fvh|as`G);ThriJB'
     'r#rvG{14Vo6Z|jk{>J<**3Vw}Z`}TrxcfCu^9}cR72V${cYizKC*6K3`3<x`em}>lpZLDT`Mytazmo6^%zx$Hheb2&e|$e*!_Rf^&m-E;>(<W%{8IP+bAB=Z7W^9PN8Nt%`#+Up|M~qn'
     '55L3u|Lx{0&JX?Ebo~qMXWajv@N?+?3gypp{XB%fV20n9BKRGY|1SIr_)FdU8SmE^<u9fFhiHF7Kg0AssQdpA@}D)oIruszq9ZunIE^^?Pc)752j>?Kz7~8f_*xp}|37~LC)kqF',
     '95dbc38af8b0ce15cd17cb9d8e68580f'),
    ('32', 8, 8,
     'c-qroU|`??VgVp#WKdwh1r8NonR}q@8pFP-8%}#_Z~x!bc=!K~*8Bgrbv$C&((~j$P@VxO{~sv-A1coPmH&?>&j6JF2-VL3l-~iApNvC415`f)nmhxN{V?<YL*0k0KNwBk8Yq7p$^8sS'
     '?uY3Y!sfpZz%Y0K#0P-50ZaG*0E5l3SO',
     'c84ee0b63cf8bcf48ab5df67b729121b'),
    ('RGBA', 48, 48,
     'c-jG`1zGxuP)<h;3K|Lk000e1NJLTq001xm001xu1^@s6R|5Hm000GTNkl<Zc$|fr-MOPW3`Ir0lmRVG6}NNfgL#;2XL%v#>V;s-wyfVR&e{I#|J8@?syeFbtS24#-OX=RwSRtJn%h5P'
     'yT-ZCp>;R*<$L7YBJW$1d|scq2zTltIpD?~E84Ih1<U$V?>;Ajhi@qR_4%=ZIgI;fjtAtKH57c)Gkn>Dyf?<f<9$x7^SQ%Q-q>&hQ)hD0YW~o8tY*{m^0YK%vHNuHbiL~9dpiyfll?un'
     'w{Ubb^ItfFRyZ(b3q<qr0>;=xFA00q>@E@5f^$vW&2C05J4Pr>EFOVrjkDqB-2Q4drmz-_=B1f0jnS28a%VHfORQze`MKm|u{T~WOma~!60$arW{h*(D=rb*@ucMnzmtYZ!&ToNsAoQ2'
     '`X2<OdvToaju8gsQO_W?unz34>R${*fH3S}be?v8z98&{H64YQ6hThCXP;P%shBBvxRBi^n?&;~A*n68120zM<=(6XoC`7a7I?<{TZiy4miJhx%PQQE!r3izp}SePs>DnN9n2Y7$Z0FT'
     'Z@tr3S&eB$3QS8yoA!OWl?z%ZZnlZ%d^NYGa1_=W_!aoHROk05p2y235oAr`b7Zp=GG-I|Av27%Pd|=kn3nT&ZJ@=e2qqBoQUQs_Entqme&ZQmj_|wYv*ys|^zXf%T4(B9L1`Dd(4^!9'
     'F@uHz#Fq`YocE3GLq@0saygeci7`Ql;w(5^^IdZc81t_*=YrLx-%e;>%;!waO3ey#RX(e}F|cXEn22UO^}A|@96R<f?k|kzxe974v%^*cO8jc~LWC7Ylg{UkD_3^H6I-W4ww+8@RUHiC'
     '4$H4HK-JR<5j^S71*<Dy9T_jt6D-TXLQa8IUroDL?t;{D!(d#+QP$HXHqAwjRf@kD#8azQ&!BUabdZ@kY~KZRh{bCa^lohKSIt<%0`lNIyMBNg?=)|0;|foAwN-d7<7sjs`t4Ou*Kh~6'
     'X&o)WcsjHuJaJ97q*Zg~N@k?nJenuAl*A$-;&iuj)>P+4uIwDY^qw3~Wg6wOrx;kM6VN847IGK^d{y?dhbwo^bYME59iPmCXCaMJNV-PIy=?gS<>LMyUJ}nD1TXxy#kqE1sCUg(Gz=~_'
     '{w&COTdSjA-I<%8F8IkCR~t}*0kx`>q^>Kgn*G{Xi2~VWh;v+vV&$&dSJgi#!Ow)*q|>&^L7aV@|GV@^V8&j;pI5qibAW%;0jJW=uUF(=*HxX$VI#DH;BHmB>^3aMrk(*qA!tTxr#r|l'
     'Q1ujKDn`w3cXd8*>=P&vjqvjdwbTWnVY2c6>arBpjY=qMozd)qyT8n_X)Z8#xX8^%XTjk9`mx7qu7ecDX&W1w!ldCfks`H{3+FO4xiJr^OANLk$vyj+=f_=YliA4WvP-okKL3%!YmI5T'
     '%vbg7#~*RRet^Mvfr+`BuCl7UIh5(yS&cp)MXZ3|DifadNu%7Tz#JcScClM<o+;H9xxm9SorzYJxUJUjn#t9ew`Y^x^`}|GbuK{NHzPOjQ=!5cmTRl}qERlYdTP1rt{j+&9g?9zNhtRc'
     'yrik?;%@(msp<=uR%tFmQfvEy*Ikr5v98Z$@^H7t^Y5y!3&lTOyja-$mqxdcJj8IJYfLOq)zdZoZRk<?`FG+lbm^)?svhG$j0cbBxpEip-vPuSS3a+2fcU;cm(Kki$fMxwajVvG<2Bv?'
     'Te#X^Ro{M~I0$m;>aq*x*mTf}{74+Zf9>t;$31wdjcL^8>@Z9=a@pUTcY`;(pks`3@GOq;tTPv&FMG4DSkXT_z}3Nwqn_~-fg)%JS@P^+r>g4y3tQuyr3B9WCjbBd07*qoM6N<$f?$Q?'
     'T>',
     'f63c131c707b9393a6855e14eff1b0ff'),
    ('P', 32, 32,
     'c-jG=0$=@!P)<h;3K|Lk000e1NJLTq001BW001Ba0{{R3fmCP50000mP)t-s+24_x;Dg?uc$uDWKk$t}&52f<ff|~A*IR{{TXWYTf|(t3J8OPBOMO}%e;pf<S7CV00006jNkl<Zc$@(s'
     '0^j`sNu?|Kz>j*;1l!rUFW~MS0M;3cR+f7++71HgaO?*e8UQ@{-=5<Sha2^=YzDmpI4=Pwy8;U+_{-1K2wfKX5#FW&Xf9H&@u=_0*~9Z4iOY)k0&YT(8{A9xiy^y1gj^;uy#X)!@&@S!'
     'tx5}d@jUBi6uALa{2$y=IcJ?+$<+NPTXx+7!YLsmp6lW%!p+`UwBdiu0pF7Mdq?`ZXj20A;iAa{9s%==6Ql{pI&YS+(lEXW4F&;^f6c5MCK|-}9Nc!R10gd2^@xk+*+UEpfCNs~>7KnO'
     '0jb|xaPBuBy9a419bly0tN|X%4l&}1xTpiixYm8Z_|*cZ_*9f8Z9rfwH00o-5Unf%mCiv_Gd7yXz=vKAO$Z!70y7-OrQzTp5wIBw{EL>Ko&pi90M*X$C)xCT$ydU3cryeiV{;4QS9m`E'
     'DB5lAV(PsB=@BmxuwSZ9i3*{E6p=&p1XIo6@b$=SiZtg2`P|~RnE;y)Tai4l`Eebrg|nFBru6~q@ddQvBbMtHPMG_J=7U54W)ZvNHqcG2K<1I&Q_)f;0y>he?fej%pX_90iSoAX;{npX'
     'dcxS#w0Z!KTQLKK=OzNs)=a`sue%wj?G*VZ@dw}mJIt^6$ssV~U*YW7Pa7O)0XSo^s_D4=0|8+}_yh&$^#ZpwQ+Z2Q-Vx9Hjp^<v(j)-LIbb5YKm#$07Y8ucGeyGm`v=hrk=H~30000<'
     'MNUMnLSTaHUNfu',
     'e0b4ee1be2be6e338a7ca96cec066c5e'),
    ('L', 16, 16,
     'c-rd>@N?(olHy`uVBq!ia0vp^0wBx*Bp9q_EZ7UAL_J*`Ln`JZZ%I#TW6(Hzq=C(C8UsVa3x=)=w(eCRg`Tc{F6*2UngD#a6PN',
     '00381d3c9abde2dd2deb6117291b8a67'),
    ('RGB', 20, 20,
     'c-jF71^4=iP)<h;3K|Lk000e1NJLTq000yK000yS0ssI20_%!e000EfNkl<Zc$@*m1UvfyU+TuUH@FVk2$NlPl)4r!V!{LR$tfS}w<8wU&!OCwn<Hzj)tPdLR6)Ohblf>shMyF@Ahe>}'
     '&qTL50@vO#kkJfU(WVm%;>%Z9@R)3x^Sgbf1mn=^AO`s_8Ldd2MVlAKwsBnDSz?`WL+pxq<nEV10ShS40|Ee)OXBO^QmzNFn-}VLOUj{(VV9^8Zx+W188DMob<vjN<iH|ea6+x(_)<MB'
     '9Hbeu(VmMD%>eC7cOU_YSho!m?smjD_`lBN?<jymZ*uIyyli}`|7iikb5I)Z>OMN)h+@+pY%SLE*~T*bV>~Ty2M*k~GzHiM+)7PdRYLqF6Fj60^1lKL>LLbji;9{P_oee&`<vLmI28dP'
     '2DJ&u>Pm>TV8!nHRs|oD(Eozf<h+&u0FB{7+j1;{2YDSI0m@0*>z{in2so|N@xvkACIXTR<k`A{4UuD!ZrE3P=>5kaS5AxJVMsBjPO{V!zywoi)AWM#qcn!{6&uX>Qa0Rl!0<;AOe6;M'
     '!A%)N6skk@;rkmHB**>iP5@FIHS<bxU^Bnb)r{%et7QVh_G2g9*tqO(tl=8DZkyV9-syTJACw2cFGw(We^Lyi=svOfZPlBv(jm1Lmyzr(aBI(X3b;*P0t|lw%_1}Nwn*if9uTpgi{D29'
     '5Sb_$q-!-T8mlwy#DVpQ=*&du_h19Tn)*ldD_`o%!9)qx3ynMf?#%?M0&V1qt=nZyeWl0PdRUtA%G|dF{rfyNQ@yLDipHmyZ*?&h2ew`I4aIutKz)+y3fqPsHD{*ou;=dJ7XWQh2=nc='
     'jLt+bs@S}xN!AeV)Ma2Y{OqURQ(eLnQ8vS!FZ7F%ka!M=2Iu4K`~|zCBv)IwNI^8Ox?cjsVB;*QLI+%lV62!aCtBKj{T2%9l}pESt?d+^yWDh})JGl~&@Qy_B^&@B<gRWE2A!Y(Qp-*-'
     'S@5U=9iflYca7eg#6ZLOG9>iXJT*=H`S<{NQ6tPgxY3hcrr@ll1k?MDoU8qZcr`eY^B9oRxs%~6-o|OZ0S`y~k1#K;4N#3)yI{EtO>`Q&F_T>lTMpGLzI(MRF&8`_=Zgs%ccxOkwwByr'
     '_{1WPVzWx?MNgX~ApkIMFP0?5-y5qak`CnOA{;g4;O^-a$Me-s$Z1Ht6W{DstOp*xO)h+82Ok-`Vtf4mqV3~#Y^w$4zbpX_U%E=o+bKlM22m&Q>~saes}<X%e_blW)l%>jQ{1He;x_yA'
     '12D#WJUNPzeeXrj^LjK-?qB415kD0I4omM>n_7D6+W?O1Hv4%d)Q^#vNFE+d>p`FML|oSg>Z15D2VM+nE>}}%sA1;hs%jn6&Bfj(K2kQ>0&w4-ZCeg|iTxDm<=^%b*{PqTE#?pU5r}{w'
     '=*mP7QW9WR!ZwUW61Iwr$=AWwr#<)Bt<RKbCL>M;H3Y=T;b)MwFfAcL)s1H3y@*=7^^MX7$9o6*QK^KV_3AwBObVm%cOt*rk4Q;5uke)S*3aj$KDZzRA~^wxRR{Ru%gRzuJw+gr*7e^M'
     'r7f(vg{6U=&7<`^B~RZMkoXhaK66S&4-w=l&*7hdPJPj#FH^)srt0tX?_}8!w<G)j0000<MNUMnLSTaM;&!<',
     'e76c9cf5a24ab85fba05a31c7215bf19'),
)


def unpacked(text):
    return zlib.decompress(base64.b85decode(text))


def with_icons(path, *icons):
    """A PE32 of one section, its resources: `icons` as (image, width, height, bits), and the group that names them."""
    group = struct.pack("<HHH", 0, 1, len(icons)) + b"".join(
        struct.pack("<BBBBHHIH", w & 255, h & 255, 0, 0, 1, bits, len(data), n + 1) for n, (data, w, h, bits) in enumerate(icons))
    leaves = [(3, n + 1, data) for n, (data, *_) in enumerate(icons)] + [(14, 1, group)]
    out, base = bytearray(), 0x1000

    def directory(entries):
        """Its entries are filled in when what they are of is there."""
        at = len(out)
        out.extend(struct.pack("<LLHHHH", 0, 0, 0, 0, 0, len(entries)) + bytes(8 * len(entries)))
        return at + 16
    kinds = sorted({kind for kind, _, _ in leaves})
    root = directory(kinds)
    for i, kind in enumerate(kinds):
        own = [leaf for leaf in leaves if leaf[0] == kind]
        struct.pack_into("<LL", out, root + 8 * i, kind, len(out) | 1 << 31)
        names = directory(own)
        for j, (_, number, data) in enumerate(own):
            struct.pack_into("<LL", out, names + 8 * j, number, len(out) | 1 << 31)
            language = directory([0])
            struct.pack_into("<LL", out, language, 1033, len(out))
            out.extend(struct.pack("<LLLL", base + len(out) + 16, len(data), 0, 0) + data + bytes(-len(data) % 4))
    raw = len(out) + 0x1FF & ~0x1FF
    directories = [(0, 0)] * 16
    directories[2] = (base, len(out))
    optional = struct.pack("<HBBLLLLLLLLLHHHHHHLLLLHHLLLLLL", 0x10B, 14, 0, 0, raw, 0, 0, base, base, 0x400000, 0x1000, 0x200, 6, 1, 0, 0, 6, 1, 0,
                           base + (len(out) + 0xFFF & ~0xFFF), 0x200, 0, 2, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    optional += b"".join(struct.pack("<LL", *d) for d in directories)
    head = b"MZ".ljust(0x3C, b"\0") + struct.pack("<L", 0x40) + b"PE\0\0" + struct.pack("<HHLLLHH", 0x14C, 1, 0, 0, 0, len(optional), 0x102) + optional
    head += struct.pack("<8sLLLLLLHHL", b".rsrc", len(out), base, raw, 0x200, 0, 0, 0, 0, 0x40000040)
    path.write_bytes(head.ljust(0x200, b"\0") + bytes(out).ljust(raw, b"\0"))
    return path


@pytest.mark.parametrize("kind, width, height, packed, answer", GOLDEN, ids=[f"{k}-{w}x{h}" for k, w, h, _, _ in GOLDEN])
def test_the_hash_is_pillows(tmp_path, kind, width, height, packed, answer):
    image = (unpacked(packed), width, height, int(kind) if kind.isdigit() else 32)
    results = {}
    assert static.pe_info(with_icons(tmp_path / "s.exe", image), results)["icon_fuzzy"] == answer and "incomplete" not in results


def test_the_largest_icon_is_the_one(tmp_path):
    images = [(unpacked(packed), w, h, int(kind) if kind.isdigit() else 32, answer) for kind, w, h, packed, answer in GOLDEN if w == h]
    small, large = next(i for i in images if i[1] == 16), next(i for i in images if i[1] == 48)
    for order in ((small, large), (large, small)):
        assert static.pe_info(with_icons(tmp_path / "s.exe", *(i[:4] for i in order)))["icon_fuzzy"] == large[4]


def test_none_and_one_that_cannot_be_read(tmp_path):
    results = {}
    assert "icon_fuzzy" not in static.pe_info(without_resources(tmp_path / "none.exe", b".text"), results) and "incomplete" not in results
    huge = struct.pack("<IiiHHIIiiII", 40, 60000, 120000, 1, 32, 0, 0, 0, 0, 0, 0)
    for image in ((unpacked(GOLDEN[0][3])[:-80], 16, 16, 1), (bytes(64), 16, 16, 32), (huge, 0, 0, 32), (b"\x89PNG\r\n\x1a\n", 0, 0, 32)):
        results = {}
        assert "icon_fuzzy" not in static.pe_info(with_icons(tmp_path / "s.exe", image), results)
        assert [n["what"] for n in results["incomplete"] if "icon" in n["what"]]


def test_a_damaged_picture_costs_nothing_but_its_hash():
    for kind, _, _, packed, _ in GOLDEN:
        data = unpacked(packed)
        for at in range(0, min(len(data), 60)):
            for value in (0, 0x7F, 0xFF):
                try:
                    picture = icon._read(data[:at] + bytes([value]) + data[at + 1:], int(kind) if kind.isdigit() else 32)
                except (IndexError, ValueError, struct.error, zlib.error):
                    continue
                assert picture is None or len(picture.pixels) == picture.width * picture.height <= icon.MAX_SIDE ** 2


def test_mimics_icon_reads_it(tmp_path):
    load_signatures(CapeConfigSection().community)
    found = [c for c in list_plugins("signatures") or () if c.name == "mimics_icon"]
    if not found:
        pytest.skip("no community signatures here")
    kind, w, h, packed, answer = GOLDEN[0]
    info = static.pe_info(with_icons(tmp_path / "s.exe", (unpacked(packed), w, h, 1)))
    for known, matches in ((answer, False), ("059dcdf32e800b5f2fe2aea2d5f045d8", True)):
        assert info["icon_fuzzy"] == answer
        assert bool(found[0]({"target": {"category": "file", "file": {"pe": {**info, "icon_fuzzy": known}}}}).run()) is matches


def test_the_hash_is_of_64_zeros_and_ones():
    one = hashlib.md5(bytes(64)).hexdigest()
    assert hashlib.md5(bytes(icon._two_colours([(1, 2, 3)] * 64))).hexdigest() == one
