{-# LANGUAGE ScopedTypeVariables #-}
{-# LANGUAGE AllowAmbiguousTypes #-}
{-# LANGUAGE TypeApplications #-}

module Parser where

import Data.List (intercalate)
import Data.Maybe (fromMaybe)
import Data.Text (Text)
import Network.Wai.SAML2.EntityDescriptor
import Network.Wai.SAML2.Response
import Network.Wai.SAML2.XML
import System.FilePath
import Test.Tasty
import Test.Tasty.Golden
import Text.Show.Pretty
import Text.XML.Cursor
import qualified Data.ByteString.Lazy.Char8 as BC
import qualified Data.X509 as X509
import qualified Text.XML as XML

run :: forall t. (FromXML t, Show t) => FilePath -> IO BC.ByteString
run = runWith (id :: t -> t)

-- | Parses the file and pretty-prints what the function makes of the result.
runWith :: forall t s. (FromXML t, Show s) => (t -> s) -> FilePath -> IO BC.ByteString
runWith f src = do
    doc <- XML.readFile XML.def src
    resp <- parseXML (fromDocument doc)
    pure $ BC.pack $ ppShow (f resp)

tests :: TestTree
tests = testGroup "Parse SAML2 response"
    [ mkGolden @Response $ prefix </> "keycloak.xml"
    , mkGolden @Response $ prefix </> "okta.xml"
    , mkGolden @Response $ prefix </> "google.xml"
    , goldenWith (runWith summariseMetadata) $ prefix </> "metadata/keycloak.xml"
    , goldenWith (runWith summariseMetadata) $ prefix </> "metadata/google.xml"
    ]
    where
        prefix = "tests/data"
        mkGolden :: forall t. (FromXML t, Show t) => FilePath -> TestTree
        mkGolden = goldenWith (run @t)
        goldenWith :: (FilePath -> IO BC.ByteString) -> FilePath -> TestTree
        goldenWith render path = goldenVsStringDiff
                (takeBaseName path)
                (\ref new -> ["diff", "-u", ref, new])
                (path <.> "expected")
                (render path)

-- | The values in IdP metadata that a service provider relies on. Unlike the
-- 'Show' output of an 'IDPSSODescriptor', this does not depend on how
-- crypton-x509 represents a certificate internally, which changed in
-- crypton-x509 1.11.
data MetadataSummary = MetadataSummary
    { metadataEntityID :: Text
    , metadataNameIDFormats :: [Text]
    , metadataSingleSignOnServices :: [(Binding, Text)]
    , metadataCertificates :: [CertificateSummary]
    } deriving Show

data CertificateSummary = CertificateSummary
    { certificateSubject :: String
    , certificateIssuer :: String
    , certificateSerial :: Integer
    , certificateValidity :: String
    , certificateSignatureAlgorithm :: X509.SignatureALG
    , certificatePublicKey :: X509.PubKey
    } deriving Show

summariseMetadata :: IDPSSODescriptor -> MetadataSummary
summariseMetadata md = MetadataSummary
    { metadataEntityID = entityID md
    , metadataNameIDFormats = nameIDFormats md
    , metadataSingleSignOnServices = singleSignOnServices md
    , metadataCertificates = map (summariseCertificate . X509.getCertificate) (x509Certificates md)
    }

summariseCertificate :: X509.Certificate -> CertificateSummary
summariseCertificate cert = CertificateSummary
    { certificateSubject = showDistinguishedName (X509.certSubjectDN cert)
    , certificateIssuer = showDistinguishedName (X509.certIssuerDN cert)
    , certificateSerial = X509.certSerial cert
    , certificateValidity = show (X509.certValidity cert)
    , certificateSignatureAlgorithm = X509.certSignatureAlg cert
    , certificatePublicKey = X509.certPubKey cert
    }

-- | A distinguished name in the usual @CN=Google, O=Google Inc.@ form.
showDistinguishedName :: X509.DistinguishedName -> String
showDistinguishedName = intercalate ", " . map element . X509.getDistinguishedElements
    where
        element (oid, value) =
            fromMaybe (intercalate "." (map show oid)) (lookup oid names)
                ++ "=" ++ BC.unpack (BC.fromStrict (X509.getCharacterStringRawData value))
        names =
            [ ([2, 5, 4, 3], "CN"), ([2, 5, 4, 6], "C"), ([2, 5, 4, 7], "L")
            , ([2, 5, 4, 8], "ST"), ([2, 5, 4, 10], "O"), ([2, 5, 4, 11], "OU")
            ]
