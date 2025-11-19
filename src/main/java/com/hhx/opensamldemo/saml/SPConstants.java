package com.hhx.opensamldemo.saml;

/**
 * Created by Privat on 4/7/14.
 */
public class SPConstants {
	public static final String SP_ENTITY_ID = "https://localhost:8443/saml2/service-provider-metadata/azure";
	public static final String ASSERTION_CONSUMER_SERVICE = "https://localhost:8443/login/saml2/sso/azure";
    public static final String IDP_METADATA_URL = "classpath:saml/idp-metadata.xml";
}
