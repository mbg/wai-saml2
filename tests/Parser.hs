{-# LANGUAGE CPP #-}
{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE AllowAmbiguousTypes #-}
{-# LANGUAGE TypeApplications #-}

module Parser where

import Network.Wai.SAML2.EntityDescriptor
import Network.Wai.SAML2.Response
import Network.Wai.SAML2.XML
import System.FilePath
import Test.Tasty
import Test.Tasty.Golden
import Text.Show.Pretty
import Text.XML.Cursor
import qualified Data.ByteString.Lazy.Char8 as BC
import qualified Text.XML as XML

run :: forall t. (FromXML t, Show t) => FilePath -> IO BC.ByteString
run src = do
    doc <- XML.readFile XML.def src
    resp <- parseXML (fromDocument doc)
    pure $ BC.pack $ ppShow (resp :: t)

tests :: TestTree
tests = testGroup "Parse SAML2 response"
    [ mkGolden @Response $ prefix </> "keycloak.xml"
    , mkGolden @Response $ prefix </> "okta.xml"
    , mkGolden @Response $ prefix </> "google.xml"
    , mkGoldenX509 @IDPSSODescriptor $ prefix </> "metadata/keycloak.xml"
    , mkGoldenX509 @IDPSSODescriptor $ prefix </> "metadata/google.xml"
    ]
    where
        prefix = "tests/data"
        mkGolden :: forall t. (FromXML t, Show t) => FilePath -> TestTree
        mkGolden path = mkGoldenWith @t path (path <.> "expected")
        mkGoldenX509 :: forall t. (FromXML t, Show t) => FilePath -> TestTree
#if MIN_VERSION_crypton_x509(1,11,0)
        mkGoldenX509 path = mkGoldenWith @t path (path <.> "x509-1.11" <.> "expected")
#else
        mkGoldenX509 = mkGolden @t
#endif
        mkGoldenWith :: forall t. (FromXML t, Show t) => FilePath -> FilePath -> TestTree
        mkGoldenWith path expected = goldenVsStringDiff
                (takeBaseName path)
                (\ref new -> ["diff", "-u", ref, new])
                expected
                (run @t path)
