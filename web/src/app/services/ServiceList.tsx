import React, { Suspense, useEffect, useState } from 'react'
import { gql, useQuery } from 'urql'
import {
  useTargetOrganizationID,
  useOrganizationManagement,
} from '../main/OrganizationManagement'
import { GenericError } from '../error-pages'
import { useURLParam } from '../actions'
import getServiceFilters, {
  stripLegacyIntegrationKeySearch,
} from '../util/getServiceFilters'
import { labelsDisabled } from '../util/labelProductPolicy'
import IntegrationKeyExpiryRecipients from './IntegrationKeyExpiryRecipients'
import ServiceCreateDialog from './ServiceCreateDialog'
import ServiceFilterContainer from './ServiceFilterContainer'
import { ServiceConnection } from '../../schema'
import ListPageControls from '../lists/ListPageControls'
import Search from '../util/Search'
import { FavoriteIcon } from '../util/SetFavoriteButton'
import CompList from '../lists/CompList'
import { CompListItemNav } from '../lists/CompListItems'

const query = gql`
  query servicesQuery($input: ServiceSearchOptions) {
    services(input: $input) {
      nodes {
        id
        name
        description
        isFavorite
      }
      pageInfo {
        hasNextPage
        endCursor
      }
    }
  }
`
const context = { suspense: false }
export default function ServiceList(): JSX.Element {
  const [urlSearch, setSearch] = useURLParam<string>('search', '')
  const search = stripLegacyIntegrationKeySearch(urlSearch)
  useEffect(() => {
    if (urlSearch !== search) setSearch(search)
  }, [urlSearch, search])
  const { labelKey, labelValue } = getServiceFilters(search)
  const [create, setCreate] = useState(false)
  const scope = useOrganizationManagement()
  const canCreate = scope?.canCreate ?? true
  const [cursor, setCursor] = useState('')

  const inputVars = {
    targetOrganizationID: useTargetOrganizationID(),
    favoritesFirst: true,
    search,
    after: cursor,
  }

  const [q] = useQuery<{ services: ServiceConnection }>({
    query,
    variables: { input: inputVars },
    context,
  })
  const nextCursor = q.data?.services.pageInfo.hasNextPage
    ? q.data?.services.pageInfo.endCursor
    : ''
  // cache the next page
  useQuery({
    query,
    variables: { input: { ...inputVars, after: nextCursor } },
    context,
    pause: !nextCursor,
  })

  if (q.error) return <GenericError error={q.error.message} />

  return (
    <React.Fragment>
      <Suspense>
        {create && <ServiceCreateDialog onClose={() => setCreate(false)} />}
      </Suspense>
      {scope &&
        (scope.identity.isPlatformAdmin ||
          scope.identity.homeOrgRole === 'ORG_ADMIN') && (
          <IntegrationKeyExpiryRecipients
            key={scope.target.id}
            id={scope.target.id}
            scope='organization'
          />
        )}
      <ListPageControls
        createLabel='Service'
        nextCursor={nextCursor}
        onCursorChange={setCursor}
        loading={q.fetching}
        {...(canCreate ? { onCreateClick: () => setCreate(true) } : {})}
        slots={{
          search: (
            <Search
              normalizeSearch={stripLegacyIntegrationKeySearch}
              endAdornment={
                !labelsDisabled() && (
                  <ServiceFilterContainer
                    value={{ labelKey, labelValue }}
                    onChange={({ labelKey, labelValue }) => {
                      setSearch(labelKey ? labelKey + '=' + labelValue : '')
                    }}
                    onReset={() => setSearch('')}
                  />
                )
              }
            />
          ),
          list: (
            <CompList>
              {q.data?.services.nodes.map((u) => (
                <CompListItemNav
                  key={u.id}
                  title={u.name}
                  subText={u.description}
                  url={u.id}
                  action={u.isFavorite ? <FavoriteIcon /> : undefined}
                />
              ))}
            </CompList>
          ),
        }}
      />
    </React.Fragment>
  )
}
