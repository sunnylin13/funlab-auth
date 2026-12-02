"""防回歸（t_dcd2c393 / funlab-auth#9）：判別值 'trader' 必須註冊於 UserEntity mapper。

根因：UserEntity polymorphic_on='role' 全倉僅註冊 user/manager/supervisor，
正式庫 role='trader' 行（user id=6）一經 ORM 載入即
`AssertionError: No such polymorphic_identity 'trader' is defined`
（journalctl 12-02 14:41:17 實拍），登入後全站 500。

期望值獨立來源：卡 body／REQ 回帖 #9469 釘選之正式庫列值 role='trader'
與帳號 trader@finfun.local（字面值非照抄實作）。
in-memory sqlite 直接建表，沿用 tests/conftest.py 之 registry 前置與
tests/unit/test_load_user.py 之 JSONB 編譯 shim。
"""
import pytest
from sqlalchemy import create_engine
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.compiler import compiles
from sqlalchemy.orm import Session
from sqlalchemy.inspection import inspect as sa_inspect


@compiles(JSONB, "sqlite")
def _jsonb_sqlite(element, compiler, **kw):  # pragma: no cover
    return "JSON"


from funlab.auth.user import UserEntity, entities_registry  # noqa: E402
from funlab.auth.utils import load_user  # noqa: E402


@pytest.fixture()
def sa_session():
    eng = create_engine("sqlite:///:memory:")
    entities_registry.metadata.create_all(eng)
    with Session(eng) as s:
        yield s


def test_trader_identity_registered():
    """Seam A：mapper 判別表含 'trader' 且指向 TraderEntity（修復前必紅＝本體指紋）。"""
    polymorphic_map = sa_inspect(UserEntity).polymorphic_map
    assert "trader" in polymorphic_map, (
        "polymorphic 判別表必須註冊 'trader'，否則正式庫 role='trader' 行"
        "（user id=6）一經 ORM 載入即 AssertionError（funlab-auth#9）"
    )
    from funlab.auth.user import TraderEntity
    assert polymorphic_map["trader"].class_ is TraderEntity


def test_load_user_returns_trader_entity(sa_session):
    """Seam B：role='trader' 資料列經 load_user() 取回 TraderEntity 實例不拋錯。

    資料列以 __table__.insert() 直插（繞過 mapper 自動填充判別欄），
    形同正式庫 id=6 之既有行：修復前經 ORM 讀取必炸
    AssertionError: No such polymorphic_identity 'trader' is defined。
    """
    sa_session.execute(
        UserEntity.__table__.insert().values(
            username="trader",
            email="trader@finfun.local",
            password="no+password+login+in+this+test",
            avatar_url="",
            state="active",
            is_admin=False,
            role="trader",
        )
    )
    sa_session.commit()
    sa_session.expunge_all()

    user = load_user("trader@finfun.local", sa_session)
    from funlab.auth.user import TraderEntity
    assert isinstance(user, TraderEntity)
    assert user.role == "trader"
